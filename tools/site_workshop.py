"""The place the SDK's site opens on (tools/build_site.py): the workshop where lanterns are made, its doors open on a
lit bench, and one lantern a language on the two ropes that leave its roof. Plain SVG in the classes of
boreale-site's landscape.css, standing on landscape.HORIZON between landscape.SAFE's edges (library/boreale-site,
docs/design.md, "Drawing a place"). Python's standard library only.
"""
from boreale_site import landscape

GROUND = landscape.HORIZON
MIDDLE = 720
#: The posts' tops, where the ropes end, and the roof's ends, where they start.
POSTS = (452, 988)
POST_TOP = 358
EAVES = (606, 834)
EAVE = 392
RIDGE = 322
SAG = 28


def rope(x0: float, y0: float, x1: float, y1: float) -> tuple[str, list[tuple[float, float]]]:
    """A slack rope between two points, and the four places of it that carry a lantern."""
    cx, cy = (x0 + x1) / 2, (y0 + y1) / 2 + 2 * SAG
    line = f'<path class="s-line" stroke-width="2" d="M{x0} {y0}Q{cx} {cy} {x1} {y1}"/>'

    def at(t: float) -> tuple[float, float]:
        return tuple((1 - t) ** 2 * a + 2 * t * (1 - t) * b + t * t * c for a, b, c in ((x0, cx, x1), (y0, cy, y1)))

    return line, [at(t) for t in (0.17, 0.39, 0.61, 0.83)]


def lantern(x: float, y: float, language: str) -> str:
    """A lit lantern hung at (x, y); its `halo` shows once the visitor picked its language (site/assets/sdk.js)."""
    return (f'<g class="lantern" data-lantern="{language}" transform="translate({x:.1f} {y:.1f}) scale(1.25)"><g class="sway">'
            f'<circle class="halo" cy="17" r="44" fill="url(#s-glow)"/><circle cy="17" r="26" fill="url(#s-glow)"/>'
            '<path class="s-line" stroke-width="1.6" d="M0 0V6"/>'
            '<path class="s-build" d="M-5.5 5.5H5.5L9.5 10.5H-9.5Z"/><rect class="s-window" x="-7.5" y="10.5" width="15" height="17" rx="2.5"/>'
            '<rect class="s-build" x="-9" y="26.5" width="18" height="3.6" rx="1.5"/></g></g>')


def place(languages: tuple[str, ...]) -> str:
    """The whole place, for the eight languages in the page's order, from the left post to the right one."""
    left, right = EAVES
    ropes = [rope(POSTS[0], POST_TOP, left, EAVE), rope(right, EAVE, POSTS[1], POST_TOP)]
    points = [point for _, four in ropes for point in four]
    trees = "".join(landscape.pine(x, h) for x, h in ((330, 118), (372, 164), (408, 96), (1040, 132), (1078, 178), (1120, 104)))
    posts = "".join(f'<path class="s-build" d="M{x - 3} {POST_TOP - 8}h6l1.5 {GROUND - POST_TOP + 8}h-9Z"/>' for x in POSTS)
    workshop = landscape.glow(MIDDLE, 430, 190) + landscape.smoke(786, RIDGE) + (
        # the chimney, the walls, then the roof with its wide eaves
        f'<path class="s-build" d="M776 {RIDGE + 2}h20v44h-20Z"/>'
        f'<path class="s-build" d="M626 {GROUND}V{EAVE - 10}L{MIDDLE} {RIDGE + 8}L814 {EAVE - 10}V{GROUND}Z"/>'
        f'<path class="s-build" d="M{MIDDLE} {RIDGE}L{right + 4} {EAVE - 4}L{right} {EAVE + 6}L{MIDDLE} {RIDGE + 17}L{left} {EAVE + 6}L{left - 4} {EAVE - 4}Z"/>'
        # the light within: the wide doorway, and the round window under the roof
        f'<path class="s-window" d="M656 {GROUND}V418q0-6 6-6H778q6 0 6 6V{GROUND}Z"/>'
        f'<circle class="s-window" cx="{MIDDLE}" cy="372" r="9"/>'
        # the doors, folded back on the walls
        f'<path class="s-build-2" d="M656 412L636 418V{GROUND}H656ZM784 412L804 418V{GROUND}H784Z"/>'
        # the bench, the lantern being made on it, two more on the shelf and the tools on the wall
        f'<path class="s-build" d="M676 462H764V467H758V{GROUND}H753V467H687V{GROUND}H682V467H676Z"/>'
        '<path class="s-build" d="M714 440H726L731 445H709ZM711 445h3.4v13h11.2v-13H729v17H711Z"/>'
        '<path class="s-build" d="M668 429h34v3h-34ZM675 418h8l2 3v8h-12v-8ZM689 418h8l2 3v8h-12v-8Z"/>'
        '<path class="s-build" d="M742 418h3v20h-3ZM738.5 418h10v5h-10ZM756 418h2.6v18h-2.6ZM753.3 432h8v10h-8Z"/>')
    return trees + posts + workshop + "".join(line for line, _ in ropes) + "".join(
        lantern(x, y, language) for (x, y), language in zip(points, languages, strict=True))
