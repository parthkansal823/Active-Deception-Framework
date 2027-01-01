"""
The flowcharts and structural diagrams of the semester 8 thesis, as editable draw.io files and as pictures.

    python -m tools.thesis_diagrams            # all: writing/thesis/diagrams/*.drawio, and .png and .pdf in writing/thesis/figures/
    python -m tools.thesis_diagrams learn      # one
    python -m tools.thesis_diagrams --lint     # look for boxes that overlap, labels that do not fit, lines through boxes

The files are made with tools/drawio.py, as in semester 7. A picture is drawn from the file, so one that was tidied by hand in draw.io keeps its layout:
`python -m tools.thesis_diagrams --pictures` draws the pictures again and leaves the files alone. Text is measured before it is broken into lines.
"""

from __future__ import annotations

import sys
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.font_manager import FontProperties
from matplotlib.patches import Circle, Ellipse, FancyBboxPatch, Polygon, Rectangle
from matplotlib.textpath import TextPath

from tools.drawio import (BASE, E_DASH, E_ORTH, ROUND, S_ACCENT, S_ACTOR, S_CIRCLE, S_DATA, S_DECISION, S_EXTERNAL, S_GROUP, S_NOTE, S_PROCESS, S_TERMINAL, S_WARN, Diagram, restyle, write)
from tools.lint_diagrams import lint
from tools.render_drawio import read

FILES, PICTURES = Path("writing/thesis/diagrams"), Path("writing/thesis/figures")
STYLES = {"p": S_PROCESS, "d": S_DECISION, "t": S_TERMINAL, "s": S_DATA, "x": S_EXTERNAL, "g": S_ACCENT, "w": S_WARN, "n": S_NOTE, "c": S_CIRCLE}
HEAD = BASE + "fontStyle=1;fillColor=#dae8fc;strokeColor=#6c8ebf;"


def flow(name: str, rows: list[list[tuple]], edges: list[tuple], *, vgap: int = 54, hgap: int = 60, horizontal: bool = False) -> Diagram:
    """Rows of (id, kind, label[, width, height]) from top to bottom, and edges (from, to[, label[, more]]). A kind is a key of STYLES."""
    d = Diagram(name, vgap=vgap, hgap=hgap, horizontal=horizontal)
    for row in rows:
        for i, kind, label, *size in row:
            w, h = size if size else ((210, 100) if kind == "d" else (230, 58))
            d.node(i, label, style=STYLES[kind], w=w, h=h)
        d.layer(*(x[0] for x in row))
    for a, b, *rest in edges:
        more = dict(rest[1]) if len(rest) > 1 else {}
        d.edge(a, b, rest[0] if rest else "", style=E_DASH if more.pop("dash", False) else E_ORTH, **more)
    return d


def sequence(name: str, actors: list[str], steps: list[tuple], *, col: int = 250, pitch: int = 62) -> Diagram:
    """Lifelines and messages: (from, to, label), a label that begins with "<" is an answer; from == to is a note on that line."""
    d = Diagram(name)
    call, back = restyle(E_ORTH, fontSize=13, strokeWidth=1.3), restyle(E_DASH, fontSize=13, strokeWidth=1.2, strokeColor="#6b6b6b")
    w, h, top, high = 190, 56, 40, pitch * (len(steps) + 1)
    for k, a in enumerate(actors):
        x = 40 + k * col
        d.node(f"h{k}", a, style=restyle(HEAD, fontSize=13), w=w, h=h, x=x, y=top)
        d.node(f"l{k}", "", style="html=1;fillColor=none;strokeColor=#9aa0a6;dashed=1;dashPattern=6 6;strokeWidth=1.4;", w=2, h=high, x=x + w // 2 - 1, y=top + h)
        d.node(f"f{k}", a, style=restyle(HEAD, fontSize=13), w=w, h=h, x=x, y=top + h + high)
    for i, (a, b, label) in enumerate(steps):
        s, t, at = actors.index(a), actors.index(b), round(pitch * (i + 1) / high, 5)
        if s == t:
            last = s == len(actors) - 1
            wide = 210 if last else 236
            x = 40 + s * col + w // 2 + (-wide - 14 if last else 14)
            d.node(f"n{i}", label, style="rounded=0;whiteSpace=wrap;html=1;fontFamily=Georgia;fontSize=12;fillColor=#fff2cc;strokeColor=#d6b656;align=left;spacingLeft=8;", w=wide, h=50, x=x, y=top + h + pitch * (i + 1) - 25)
        else:
            right = t > s
            d.edge(f"l{s}", f"l{t}", f"{i + 1}  {label.lstrip('< ')}", style=back if label.startswith("<") else call, exit_=f"{int(right)},{at}", entry=f"{int(not right)},{at}")
    return d


def bands(name: str, layers: list[tuple[str, list[tuple[str, str]]]], *, box: tuple[int, int] = (204, 56), cols: int = 5) -> Diagram:
    """Equal bands, one per layer, each with its boxes centred: (title, [(kind, label), ...])."""
    d = Diagram(name)
    gap, inner, wide = 22, 20, box[0]
    band = cols * wide + (cols - 1) * gap + 2 * inner
    y = 40
    for i, (title, items) in enumerate(layers):
        d.node(f"b{i}", title, style=restyle(S_GROUP, fontSize=13), w=band, h=box[1] + 62, x=40, y=y)
        row = len(items) * wide + (len(items) - 1) * gap
        for k, (kind, label) in enumerate(items):
            d.node(f"b{i}k{k}", label, style=STYLES[kind], w=wide, h=box[1], x=40 + (band - row) // 2 + k * (wide + gap), y=y + 42)
        if i:
            d.edge(f"b{i - 1}", f"b{i}", exit_="0.5,1", entry="0.5,0")
        y += box[1] + 62 + 34
    return d


# ------------------------------------------------------------------ what it is about ----
def overview() -> Diagram:
    d = Diagram("Overview")
    d.node("v", "Any visitor\nperson, script or AI agent", style=S_EXTERNAL, w=230, h=58, x=460, y=40)
    d.node("p", "Proxy in front of an unmodified application", style=S_PROCESS, w=330, h=54, x=410, y=140)
    columns = (("Nobody need be caught", 40, (("p", "OWN VIEW\neverybody reads from an\ninvented copy"), ("p", "their own values and what is\npublic are put back"), ("g", "answers do not depend on\nothers' private data"))),
               ("Somebody is caught", 330, (("p", "CONTAINMENT\nscore first, withhold"), ("p", "the invented copy answers\nthe deciding request too"), ("g", "nothing private leaves at\nor after the decision"))),
               ("Something is changed", 620, (("p", "TRIED ON A COPY\nwhose rows does it touch?"), ("p", "somebody else's: the real\napplication never gets it"), ("g", "others' rows stay as\nthey are"))),
               ("The day after", 910, (("p", "BREACH REPORT, JUDGE\nwhose data, and who was it?"), ("p", "TEACH, TRACE\nlearn from it; where does a\nfound file come from?"), ("g", "the people concerned\ncan be told"))))
    for k, (title, x, boxes) in enumerate(columns):
        d.node(f"g{k}", title, style=restyle(S_GROUP, fontSize=13), w=270, h=330, x=x, y=250)
        for i, (kind, label) in enumerate(boxes):
            d.node(f"g{k}b{i}", label, style=STYLES[kind], w=236, h=70, x=x + 17, y=292 + i * 94)
            if i:
                d.edge(f"g{k}b{i - 1}", f"g{k}b{i}")
        d.edge("p", f"g{k}", exit_=f"{0.2 + 0.2 * k:.2f},1", entry="0.5,0")
    d.edge("v", "p")
    return d


def two_orders() -> Diagram:
    d = Diagram("Two orders")
    d.node("ga", "Semester 7: forward first, use the score for the next request", style=S_GROUP, w=500, h=470, x=40, y=40)
    d.node("gb", "Semester 8: the decision covers the request that caused it", style=S_GROUP, w=560, h=470, x=590, y=40)
    y = [90, 170, 250, 340, 430]
    for i, (kind, label) in enumerate((("x", "Request t: UNION SELECT ..."), ("p", "The real application answers"), ("p", "Score: attack, p = 0.99999"), ("w", "The real answer leaves:\nevery password hash"), ("g", "Request t + 1 goes to the decoy"))):
        d.node(f"a{i}", label, style=STYLES[kind], w=300, h=52, x=140, y=y[i])
        if i:
            d.edge(f"a{i - 1}", f"a{i}")
    d.node("b0", "Request t: UNION SELECT ...", style=S_EXTERNAL, w=250, h=52, x=745, y=90)
    d.node("b1", "Diverted under\nevery possible answer?", style=S_DECISION, w=230, h=96, x=755, y=172)
    d.node("b2", "Rule 1: the decoy answers t;\nthe application never sees it", style=S_ACCENT, w=240, h=58, x=610, y=330)
    d.node("b3", "The application answers,\nthe score uses the answer", style=S_PROCESS, w=240, h=58, x=890, y=330)
    d.node("b4", "Rule 2: if diverted, drop it,\nand the decoy answers t", style=S_ACCENT, w=240, h=58, x=890, y=430)
    d.edge("b0", "b1"); d.edge("b1", "b2", "yes", exit_="0,0.5", entry="0.5,0"); d.edge("b1", "b3", "no", exit_="1,0.5", entry="0.5,0"); d.edge("b3", "b4")
    return d


def questions() -> Diagram:
    d = Diagram("Questions, parts, evidence")
    rows = (("RQ1  What leaves, and when?", "Leak measure at the\nattacker's end", "portal and Juice Shop,\n5 arms"), ("RQ2  Does containing change\na decision?", "Rules 1 and 2,\nProposition 1", "8,000 paired sessions,\ntwo detectors"),
            ("RQ3  Must somebody be caught?", "Own view,\nPropositions 2 and 3", "four applications,\ntwo worlds"), ("RQ4  Whose data had left,\nand who was it?", "Breach report, judge,\nProposition 4", "162 sessions,\nthree applications"),
            ("RQ5  What about changes?", "Trial copy,\nProposition 5", "BAC-BENCH,\n20 published attacks"), ("RQ6  Does it fit a site nobody\nprepared it for?", "learn, check, serve", "Vikunja; PostgreSQL;\nMariaDB; Homebox"),
            ("RQ7  Can it find its own holes,\nand close them?", "Practice, nights,\nlocks", "15 days on three applications,\n12 on four"))
    for x, head in ((40, "Question"), (360, "Part of the system"), (650, "Evidence")):
        d.node(f"h{x}", head, style=HEAD, w=250 if x == 40 else 230, h=40, x=x, y=40)
    for i, (q, part, proof) in enumerate(rows):
        y = 104 + i * 88
        d.node(f"q{i}", q, style=S_EXTERNAL, w=250, h=62, x=40, y=y)
        d.node(f"s{i}", part, style=S_PROCESS, w=230, h=62, x=360, y=y)
        d.node(f"e{i}", proof, style=S_ACCENT, w=230, h=62, x=650, y=y)
        d.edge(f"q{i}", f"s{i}", exit_="1,0.5", entry="0,0.5"); d.edge(f"s{i}", f"e{i}", exit_="1,0.5", entry="0,0.5")
    return d


def trust() -> Diagram:
    d = Diagram("Trust boundaries")
    d.node("g0", "Outside: not trusted", style=S_GROUP, w=250, h=400, x=40, y=40)
    d.node("g1", "The operator's computer: trusted", style=S_GROUP, w=760, h=400, x=350, y=40)
    for i, label in enumerate(("Honest visitor", "Attacker\nmay hold an account,\nmay know of decoys", "Chat program\nwith its own account")):
        d.node(f"o{i}", label, style=S_EXTERNAL, w=200, h=74, x=65, y=90 + i * 110)
    d.node("p", "Proxy\nknows who asks by their\npassword or session", style=S_PROCESS, w=220, h=330, x=390, y=80)
    d.node("r", "Real application\nand its database", style=S_WARN, w=210, h=66, x=850, y=80)
    d.node("t", "Invented copy\nnobody real in it", style=S_ACCENT, w=210, h=66, x=850, y=190)
    d.node("u", "Trial copy: real data,\nanswers nobody", style=S_WARN, w=210, h=66, x=850, y=300)
    for i in range(3):
        d.edge(f"o{i}", "p", exit_="1,0.5", entry=f"0,{(90 + i * 110 + 37 - 80) / 330:.4f}")
    d.edge("p", "r", "changes; pages of files", exit_="1,0.1", entry="0,0.5"); d.edge("p", "t", "every reading request", exit_="1,0.4333", entry="0,0.5"); d.edge("p", "u", "every change, first", exit_="1,0.7667", entry="0,0.5")
    return d


# ------------------------------------------------------------------ the system ----
def architecture() -> Diagram:
    return bands("Architecture", [
        ("Edge", [("p", "Reverse proxy\nadf/proxy/proxy.py"), ("p", "Session identity\nsession.py"), ("p", "One clock\nclock.py")]),
        ("Detection (semester 7, frozen; a second one)", [("p", "Features and\nfirst detector"), ("p", "Second detector:\nasks a parser"), ("p", "Taught weights\n(from the judge)"), ("p", "Policy\nPASS / BAIT / DIVERT")]),
        ("Protection", [("g", "Containment\nscore first, withhold"), ("g", "Own view\nownview.py"), ("g", "Shared rows,\npeople let in"), ("g", "Trial copy\ntrial.py")]),
        ("Copies", [("p", "Plan of the copy\ntwin.py"), ("p", "Mixed columns\nmixed.py"), ("p", "Live source\nlive.py"), ("p", "PostgreSQL,\nMariaDB")]),
        ("Afterwards", [("p", "Breach report"), ("p", "Judge"), ("p", "Teach"), ("p", "Trace")]),
        ("Evidence", [("s", "Hash-chained log"), ("s", "Frozen artefacts"), ("s", "Settings learnt")])])


def request() -> Diagram:
    return flow("One request", [
        [("a", "x", "A request arrives")], [("b", "p", "Whose session is it?\ncookie, the application's token, a secret of the decoy")], [("c", "d", "Already in\nthe decoy?")],
        [("d", "p", "Score the request against\nevery possible answer"), ("z", "g", "The decoy answers;\nwhat this visitor knew stays true")], [("e", "d", "Divert under\nall of them?")],
        [("f", "p", "The real application answers"), ("y", "g", "Rule 1: the decoy answers,\nthe application never sees it")], [("g", "p", "Score with the real answer")], [("h", "d", "Divert?")],
        [("i", "t", "The answer leaves\n(with a bait, if the policy says so)"), ("x", "g", "Rule 2: the real answer is dropped,\nthe decoy answers")]],
        [("a", "b"), ("b", "c"), ("c", "d", "no"), ("c", "z", "yes", {"exit_": "1,0.5", "entry": "0.5,0"}), ("d", "e"), ("e", "f", "no"), ("e", "y", "yes", {"exit_": "1,0.5", "entry": "0.5,0"}), ("f", "g"), ("g", "h"), ("h", "i", "no"), ("h", "x", "yes", {"exit_": "1,0.5", "entry": "0.5,0"})],
        vgap=46, hgap=70)


def the_copy() -> Diagram:
    return flow("Making the invented copy", [
        [("a", "s", "Schema and data of the\nreal database, read only")], [("b", "p", "Which table holds passwords?\nThat is the table of people")], [("c", "p", "Which tables refer to a person?\nby key, or found by their values")],
        [("d", "d", "What is a\ncolumn?")],
        [("k", "p", "Key, reference, date, flag, role:\nit stays", 210, 64), ("s", "p", "A word several rows share:\nstays, or is mixed for each visitor", 230, 64), ("v", "p", "A value of one person:\nanother of the same shape", 210, 64)],
        [("e", "p", "One invented person per account, the same in every table;\ntheir password hash can be cracked", 400, 58)], [("f", "d", "Any private value\nleft in the file?", 220, 104)],
        [("g", "t", "The copy starts beside\nthe application"), ("h", "w", "Stop, and say where")]],
        [("a", "b"), ("b", "c"), ("c", "d"), ("d", "k", "", {"exit_": "0,0.5", "entry": "0.5,0"}), ("d", "s"), ("d", "v", "", {"exit_": "1,0.5", "entry": "0.5,0"}), ("k", "e"), ("s", "e"), ("v", "e"), ("e", "f"), ("f", "g", "no", {"exit_": "0,0.5", "entry": "0.5,0"}), ("f", "h", "yes", {"exit_": "1,0.5", "entry": "0.5,0"})],
        vgap=46, hgap=36)


def moved_visitor() -> Diagram:
    return sequence("A visitor who is moved while signed in", ["Visitor", "Proxy", "Real application", "Invented copy"], [
        ("Visitor", "Proxy", "sign in, open my profile"), ("Proxy", "Real application", "forward"), ("Real application", "Proxy", "< my real address"), ("Proxy", "Proxy", "remember: this session has seen these values"), ("Proxy", "Visitor", "< my real address"),
        ("Visitor", "Proxy", "an injection"), ("Proxy", "Proxy", "decision: divert"), ("Proxy", "Invented copy", "the same request, private values exchanged"), ("Invented copy", "Proxy", "< the answer, everybody invented"), ("Proxy", "Proxy", "put back only what this session had seen"),
        ("Proxy", "Visitor", "< my address is still mine, the others are invented"), ("Visitor", "Proxy", "a token that exists only in the copy"), ("Proxy", "Proxy", "stays in the copy; the original never sees it")], col=270)


def own_view_read() -> Diagram:
    return sequence("Own view: a request that reads", ["Visitor", "Proxy", "Invented copy", "Real application"], [
        ("Visitor", "Proxy", "GET /orders"), ("Proxy", "Proxy", "who is it? by their password, not by what the application says"), ("Proxy", "Invented copy", "my values exchanged for their stand-ins"), ("Invented copy", "Proxy", "< an answer in which everybody is invented"),
        ("Proxy", "Proxy", "put back: my own values; what the site shows to anybody"), ("Proxy", "Visitor", "< my orders, as they are"), ("Real application", "Real application", "was never asked, so the answer cannot depend on others")], col=270)


def change() -> Diagram:
    return flow("Own view: a request that changes something", [
        [("a", "x", "POST, PUT, PATCH or DELETE")], [("b", "p", "Trial copy with the real data\ncarries it out; triggers write down\nwhich rows it touched", 270, 74)], [("c", "d", "A row of\nsomebody else, or\na rank?", 220, 116)],
        [("d", "p", "The real application gets it"), ("w", "w", "It never gets it: the trial copy is put\nright, the visitor goes on in the decoy", 300, 62)], [("e", "p", "Look at the trial copy again:\nan application may answer first\nand write afterwards", 270, 74)],
        [("f", "p", "The invented copy gets it too,\nwith a stand-in for each private value", 270, 60)], [("g", "t", "The visitor gets the invented\ncopy's answer, own values put back", 270, 60)]],
        [("a", "b"), ("b", "c"), ("c", "d", "no"), ("c", "w", "yes", {"exit_": "1,0.5", "entry": "0.5,0"}), ("d", "e"), ("e", "f"), ("f", "g")], vgap=46)


def one_clock() -> Diagram:
    return flow("One clock", [
        [("a", "x", "A request for a kind of page")], [("b", "d", "Who answers?", 190, 84)], [("c", "p", "Real application"), ("d", "p", "Invented copy")], [("e", "p", "The recent times of this kind of page,\nof both together, give the time it is due", 340, 60)],
        [("f", "d", "Is the answer\nready early?", 200, 90)], [("g", "p", "Hold it until it is due"), ("h", "p", "Send it, and\nremember its time")], [("i", "t", "One request no longer tells who answered")]],
        [("a", "b"), ("b", "c", "", {"exit_": "0,0.5", "entry": "0.5,0"}), ("b", "d", "", {"exit_": "1,0.5", "entry": "0.5,0"}), ("c", "e"), ("d", "e"), ("e", "f"), ("f", "g", "yes", {"exit_": "0,0.5", "entry": "0.5,0"}), ("f", "h", "no", {"exit_": "1,0.5", "entry": "0.5,0"}), ("g", "i"), ("h", "i")], vgap=44)


def learn() -> Diagram:
    return flow("learn: settings that nobody writes", [
        [("a", "x", "How to start the application,\nand where its database is")], [("b", "p", "Copies filled with\ninvented people")], [("c", "p", "Sign in as several of them.\nWhich form, which cookie, which token?")],
        [("d", "p", "Find the addresses: links, scripts,\ndescriptions of the interface, numbers", 290, 58)], [("e", "p", "Who is shown what?\nnobody signed in, one person, another one", 280, 58)],
        [("f", "g", "Everybody sees it,\nand it is no secret:\npublic", 200, 72), ("g", "p", "Those who share see it:\na rule from the\ndatabase", 200, 72), ("h", "w", "It cannot decide:\nhide, and ask\nyes or no", 200, 72)],
        [("i", "p", "Its own trial: does anything of others come out,\nis anything of one's own missing?", 360, 58)], [("j", "d", "Passed?", 170, 84)], [("k", "t", "Settings, the open questions,\nand the holes it has found"), ("l", "w", "Says what is missing,\nand protects nothing")]],
        [("a", "b"), ("b", "c"), ("c", "d"), ("d", "e"), ("e", "f", "", {"exit_": "0,0.5", "entry": "0.5,0"}), ("e", "g"), ("e", "h", "", {"exit_": "1,0.5", "entry": "0.5,0"}), ("f", "i"), ("g", "i"), ("h", "i"), ("i", "j"), ("j", "k", "yes", {"exit_": "0,0.5", "entry": "0.5,0"}), ("j", "l", "no", {"exit_": "1,0.5", "entry": "0.5,0"})],
        vgap=42, hgap=44)


def mixing() -> Diagram:
    d = Diagram("Values that several people share")
    d.node("g0", "What is in the database", style=S_GROUP, w=250, h=300, x=40, y=40)
    d.node("g1", "What a stranger reads", style=S_GROUP, w=270, h=300, x=350, y=40)
    d.node("g2", "What Asha, whose row it is, reads", style=S_GROUP, w=290, h=300, x=680, y=40)
    for i, (real, seen, own) in enumerate((("Asha: diabetes", "Meera P.: asthma", "Asha: diabetes"), ("Ravi: asthma", "Kiran S.: anxiety", "Kiran S.: diabetes"), ("Zoya: anxiety", "Tara B.: asthma", "Tara B.: anxiety"))):
        y = 96 + i * 78
        d.node(f"r{i}", real, style=S_WARN, w=200, h=46, x=65, y=y)
        d.node(f"s{i}", seen, style=S_PROCESS, w=210, h=46, x=380, y=y)
        d.node(f"o{i}", own, style=S_ACCENT if not i else S_PROCESS, w=220, h=46, x=715, y=y)
        d.edge(f"r{i}", f"s{i}", "drawn" if not i else "", exit_="1,0.5", entry="0,0.5", label_dy=-6)
        d.edge(f"s{i}", f"o{i}", "read back" if not i else "", exit_="1,0.5", entry="0,0.5", label_dy=-6)
    return d


def databases() -> Diagram:
    return flow("Databases that are not SQLite", [
        [("a", "s", "The operator's PostgreSQL\nor MariaDB server", 230, 70)], [("b", "p", "One dump, by a program that only reads")],
        [("c", "s", "A server of our own, in a temporary\nfolder: one template", 260, 74), ("d", "s", "A mirror in SQLite: the same rows,\nkeys and rules", 260, 74)],
        [("e", "p", "Copies of the application run here,\nwith a role that may start nothing", 260, 58), ("f", "p", "Plan, judge, reports and teaching\nwork here, as with SQLite", 260, 58)], [("g", "t", "The same names, settings and\nzeros as with SQLite", 260, 58)]],
        [("a", "b"), ("b", "c", "", {"exit_": "0,0.5", "entry": "0.5,0"}), ("b", "d", "", {"exit_": "1,0.5", "entry": "0.5,0"}), ("c", "e"), ("d", "f"), ("f", "e", "changes", {"exit_": "0,0.5", "entry": "1,0.5", "label_dy": -8}), ("e", "g"), ("f", "g")], vgap=52, hgap=90)


# ------------------------------------------------------------------ the day after ----
def breach() -> Diagram:
    return flow("The breach report", [
        [("a", "s", "The log: every request\nof one session", 210, 66), ("b", "s", "The database\nof that morning", 210, 66)], [("c", "p", "2k copies of the unmodified application. In each, half of\nthe people have other private values; no two the same half", 410, 60)],
        [("d", "p", "Make the session's requests\nagain on every copy")], [("e", "p", "Whoever's data an answer shows,\nit changes in exactly their copies")], [("f", "p", "Turn it round, four times: everybody\nwho is NOT named gets other values", 290, 58)], [("g", "d", "Does any\nanswer change?", 210, 100)],
        [("h", "t", "Complete: these people,\nthese columns, these requests"), ("i", "w", "Somebody is missing:\nsays so, and goes on looking")]],
        [("a", "c"), ("b", "c"), ("c", "d"), ("d", "e"), ("e", "f"), ("f", "g"), ("g", "h", "no", {"exit_": "0,0.5", "entry": "0.5,0"}), ("g", "i", "yes", {"exit_": "1,0.5", "entry": "0.5,0"})], vgap=44, hgap=80)


def judge() -> Diagram:
    return flow("The judge", [
        [("a", "s", "The whole log: all sessions,\nin their order", 230, 66)], [("b", "p", "Again on copies in step: some with the same\ndata, the others with half of the people changed", 360, 60)], [("c", "d", "For each session:\nsigned in?", 220, 104)],
        [("d", "p", "Only copies count in which\ntheir own data is unchanged"), ("e", "p", "All copies count")], [("f", "d", "Do answers on pages that\nare not public depend on\nothers' private data?", 300, 130)],
        [("g", "w", "Hostile, from this\nrequest on"), ("h", "t", "Cleared: what they obtained\nwas theirs, or public")]],
        [("a", "b"), ("b", "c"), ("c", "d", "yes", {"exit_": "0,0.5", "entry": "0.5,0"}), ("c", "e", "no", {"exit_": "1,0.5", "entry": "0.5,0"}), ("d", "f"), ("e", "f"), ("f", "g", "yes", {"exit_": "0,0.5", "entry": "0.5,0"}), ("f", "h", "no", {"exit_": "1,0.5", "entry": "0.5,0"})], vgap=48, hgap=90)


def teaching() -> Diagram:
    d = Diagram("The judge teaches the detector")
    boxes = (("a", "p", "By day: own view answers,\na detector watches", 40, 40), ("b", "s", "The log of the day", 420, 40), ("c", "p", "By night: the judge says which\nrequests obtained others' data", 780, 40),
             ("d", "p", "Requests that were in vain\nare no example", 780, 190), ("e", "p", "Two weights, never below 0: which\nforms of request, how many things", 410, 190), ("f", "d", "Would it move\nanybody cleared?", 40, 172), ("g", "g", "Tomorrow the detector\nknows this site", 40, 340), ("h", "p", "Smaller weights", 410, 340))
    for i, kind, label, x, y in boxes:
        d.node(i, label, style=STYLES[kind], w={"s": 230, "g": 190}.get(kind, 270), h=104 if kind == "d" else 66, x=x if kind != "s" else x + 20, y=y)
    for a, b, label, out, into in (("a", "b", "", "1,0.5", "0,0.5"), ("b", "c", "", "1,0.5", "0,0.5"), ("c", "d", "", "0.5,1", "0.5,0"), ("d", "e", "", "0,0.5", "1,0.5"), ("e", "f", "", "0,0.5", "1,0.4904"), ("f", "g", "no", "0.5,1", "0.7105,0")):
        d.edge(a, b, label, exit_=out, entry=into)
    d.edge("f", "h", "yes", exit_="0.7778,0.7222", entry="0,0.12"); d.edge("h", "e", exit_="0.5,0", entry="0.5,1")
    return d


def trace() -> Diagram:
    return flow("A file was found", [
        [("a", "x", "A file from outside")], [("b", "d", "Whose values\nare in it?", 210, 96)], [("c", "g", "Invented ones: it came through\nthe guard. They exist nowhere else", 260, 60), ("d", "w", "Real ones: from before the guard,\nor another way", 260, 60)],
        [("e", "p", "Who received them?\nfrom what the guard answered", 260, 58), ("f", "p", "Who received them?\nfrom the judge and the breach reports", 260, 58)], [("g", "d", "Did one visitor\nhave all of it?", 220, 100)],
        [("h", "t", "Named, the one with\nlittle else first", 210, 58), ("i", "p", "The fewest who had\nit together", 210, 58), ("j", "p", "Something nobody had:\nit came another way", 210, 58)]],
        [("a", "b"), ("b", "c", "", {"exit_": "0,0.5", "entry": "0.5,0"}), ("b", "d", "", {"exit_": "1,0.5", "entry": "0.5,0"}), ("c", "e"), ("d", "f"), ("e", "g"), ("f", "g"), ("g", "h", "yes", {"exit_": "0,0.5", "entry": "0.5,0"}), ("g", "i", "several"), ("g", "j", "nobody", {"exit_": "1,0.5", "entry": "0.5,0"})], vgap=48, hgap=46)


def retest() -> Diagram:
    d = flow("An attack becomes a test", [
        [("a", "x", "The log of the day,\nand which version ran")], [("b", "p", "The judge: which request obtained or\nchanged what is somebody else's?", 300, 60)], [("c", "p", "Leave out one request after the other,\nas long as the last one still does it", 300, 60)],
        [("d", "p", "Database and requests with\ninvented people instead", 250, 60), ("e", "p", "Many other ways to ask\nfor the same", 250, 60), ("f", "p", "What honest visitors asked, and\nwhat everybody there may see", 250, 60)],
        [("g", "s", "The test", 200, 74)], [("i", "p", "All of it on copies of the repaired version,\nin which half of the people have other private data", 360, 60)],
        [("j", "d", "Does an answer still\ndepend on others?", 230, 110), ("k", "d", "Does everybody else\nget what they did?", 230, 110)],
        [("l", "w", "Still open: by the old way,\nor only by another one", 230, 60), ("m", "g", "Repaired, or a question\nto the operator", 200, 60), ("n", "w", "Something else\nis broken", 230, 60)]],
        [("a", "b"), ("b", "c"), ("c", "d", "", {"exit_": "0,0.5", "entry": "0.5,0"}), ("c", "e"), ("c", "f", "", {"exit_": "1,0.5", "entry": "0.5,0"}), ("d", "g", "", {"exit_": "0.5,1", "entry": "0,0.5"}), ("e", "g"), ("f", "g", "", {"exit_": "0.5,1", "entry": "1,0.5"}),
         ("g", "i"), ("i", "j"), ("i", "k"), ("j", "l", "yes", {"exit_": "0,0.5", "entry": "0.5,0"}), ("j", "m", "no"), ("k", "m", "yes"), ("k", "n", "no", {"exit_": "1,0.5", "entry": "0.5,0"})])
    d.node("h", "The repaired\nversion", style=STYLES["x"], w=150, h=60, x=60, y=630)
    d.edge("h", "i", exit_="1,0.5", entry="0,0.5")
    return d


def grows() -> Diagram:
    d = flow("Night after night", [
        [("a", "x", "The day: what visitors asked,\nand what they were answered", 250, 58)],
        [("b", "p", "The judge: who obtained\nwhat is somebody else's?", 250, 60), ("c", "p", "One honest request of each kind,\nasked by an invented person", 260, 60)],
        [("e", "p", "Mark today's detector:\nwhom did it miss, whom did it\nmove without reason?", 250, 74), ("d", "p", "Ask on copies for what belongs to\nsomebody else, in every way we know.\nThe same judge says what worked", 290, 74)],
        [("g", "p", "Learn: the day, the practice,\nand what is remembered", 270, 60), ("m", "s", "Remembered:\nshapes of visits, and nobody", 230, 80)],
        [("h", "d", "On all of that no worse\nthan the old one?", 250, 110)],
        [("i", "g", "The new detector.\nThe proxy takes it while it runs", 250, 60), ("j", "w", "The old one stays", 190, 60)]],
        [("a", "b"), ("a", "c"), ("c", "d"), ("b", "e"), ("e", "g"), ("d", "g"), ("m", "g"), ("g", "h"), ("h", "i", "yes"), ("h", "j", "no")])
    return d


def lock() -> Diagram:
    return flow("From a hole to a lock", [
        [("a", "x", "Practice on a copy: this request\ngot what is somebody else's", 260, 58)],
        [("b", "p", "Which place of it names a thing\nthat somebody else owns?", 260, 58)],
        [("c", "p", "A lock: here only what\nis one's own", 230, 58), ("d", "p", "No such place: text, field,\npage or signed in", 230, 58)],
        [("e", "d", "Would an honest visitor\nof that day have met it?", 260, 110), ("w", "w", "Not kept, and said so", 200, 58)],
        [("f", "d", "The attack once more, through\nthe lock. Does it still\nget anything?", 270, 130), ("o", "w", "Still open, and said so", 200, 58)],
        [("g", "g", "The proxy uses it.\nNo copy of the site is needed", 260, 58)]],
        [("a", "b"), ("b", "c", "yes"), ("b", "d", "no"), ("c", "e"), ("d", "e"), ("e", "w", "yes"), ("e", "f", "no"), ("f", "o", "yes"), ("f", "g", "no")])


def assistant() -> Diagram:
    return sequence("An assistant that asks for one person", ["Customer", "Chat program", "Language model", "Proxy", "Copies"], [
        ("Customer", "Chat program", "my session, and a question"), ("Chat program", "Language model", "the question, without the session"), ("Language model", "Chat program", "< ask for /people/7"), ("Chat program", "Proxy", "GET /people/7, header: this customer's session"),
        ("Proxy", "Proxy", "is this account one that may ask for others?"), ("Proxy", "Copies", "read as this customer"), ("Copies", "Proxy", "< person 7, invented"), ("Proxy", "Chat program", "< person 7, invented"), ("Chat program", "Language model", "< the answer"),
        ("Language model", "Language model", "never had person 7, so nobody can talk it out of them"), ("Chat program", "Customer", "< an answer")], col=245)


# ------------------------------------------------------------------ as in semester 7 ----
def context() -> Diagram:
    d = Diagram("Data flow, level 0")
    d.node("p", "0\nDeception framework", style=restyle(S_CIRCLE, fontSize=14), w=250, h=170, x=420, y=170)
    for i, label, x, y in (("v", "Visitors", 40, 60), ("a", "Real application", 850, 60), ("o", "Operator", 40, 370), ("d", "Database, read only", 850, 370)):
        d.node(i, label, style=S_EXTERNAL, w=200, h=70, x=x, y=y)
    d.edge("v", "p", "requests", exit_="1,0.3", entry="0.25,0.05"); d.edge("p", "v", "answers", exit_="0,0.35", entry="0.5,1"); d.edge("p", "a", "changes, and pages of files", exit_="0.75,0.05", entry="0,0.3"); d.edge("a", "p", "answers", exit_="0.5,1", entry="1,0.35")
    d.edge("o", "p", "how to start it, answers to questions", exit_="1,0.7", entry="0.25,0.95"); d.edge("p", "o", "reports, names", exit_="0,0.65", entry="0.5,0"); d.edge("d", "p", "schema, rows", exit_="0,0.7", entry="0.75,0.95")
    return d


def data_flow() -> Diagram:
    d = Diagram("Data flow, level 1")
    P = lambda i, label, x, y: d.node(i, label, style=S_CIRCLE, w=190, h=100, x=x, y=y)
    P("p1", "1\nKnow the visitor", 330, 40); P("p2", "2\nScore", 640, 40); P("p3", "3\nAnswer from\nthe copy", 640, 230); P("p4", "4\nTry a change", 330, 230); P("p5", "5\nLearn the site", 40, 420); P("p6", "6\nJudge, report,\nteach, trace", 640, 420)
    d.node("v", "Visitors", style=S_EXTERNAL, w=170, h=60, x=40, y=60); d.node("a", "Real application", style=S_EXTERNAL, w=170, h=60, x=40, y=250); d.node("o", "Operator", style=S_EXTERNAL, w=170, h=60, x=960, y=440)
    d.node("s1", "D1  Sessions", style=S_DATA, w=170, h=66, x=960, y=57); d.node("s2", "D2  Pairs: real value,\nstand-in", style=S_DATA, w=180, h=70, x=955, y=245); d.node("s3", "D3  Settings", style=S_DATA, w=170, h=66, x=340, y=437); d.node("s4", "D4  Log", style=S_DATA, w=170, h=66, x=650, y=600)
    d.edge("v", "p1", "request", exit_="1,0.5", entry="0,0.5"); d.edge("p1", "p2", "", exit_="1,0.5", entry="0,0.5"); d.edge("p2", "s1", "belief", exit_="1,0.5", entry="0,0.5"); d.edge("p2", "p3", "read"); d.edge("p1", "p4", "change"); d.edge("p4", "a", "only what is\nthe visitor's own", exit_="0,0.5", entry="1,0.5")
    d.edge("s2", "p3", "", exit_="0,0.5", entry="1,0.5"); d.edge("p4", "p3", "carry out on the copy", exit_="1,0.5", entry="0,0.5"); d.edge("p5", "s3", "", exit_="1,0.5", entry="0,0.5"); d.edge("a", "p5", "copies of it", exit_="0.5,1", entry="0.5,0"); d.edge("s3", "p4", "", exit_="0.5,0", entry="0.5,1")
    d.edge("p3", "p6", "what was answered"); d.edge("s4", "p6", "", exit_="0.5,0", entry="0.5,1"); d.edge("p6", "o", "names, people", exit_="1,0.5", entry="0,0.5")
    return d


def use_cases() -> Diagram:
    d = Diagram("Use cases")
    d.node("g", "Deception framework", style=S_GROUP, w=660, h=780, x=230, y=30)
    who = (("op", "Operator", 70, 360), ("vi", "Visitor", 980, 150), ("at", "Attacker", 980, 400), ("ch", "Chat program", 980, 640))
    for i, label, x, y in who:
        d.node(i, label, style=S_ACTOR, w=44, h=80, x=x, y=y)
    left = ("Learn a site\n(learn)", "Try the protection\n(check)", "Watch only\n(watch)", "Protect it\n(serve)", "Whose data had left?\n(breach)", "Who was it?\n(judge)", "Teach the detector\n(teach)", "Where is a file from?\n(trace)",
            "Attack itself, and learn\n(grow)", "Lock what that finds\n(lock)", "Is it repaired?\n(holes, retest)")
    right = ("Read my own data", "Change my own data", "Get invented people\ninstead of others", "Be kept in the copy", "Ask for one customer")
    for i, label in enumerate(left):
        d.node(f"l{i}", label, style=S_CIRCLE, w=220, h=56, x=270, y=66 + i * 66)
        d.edge("op", f"l{i}", style=restyle(E_ORTH, endArrow="none"), exit_="1,0.4", entry="0,0.5")
    for i, label in enumerate(right):
        d.node(f"r{i}", label, style=S_CIRCLE, w=230, h=66, x=620, y=100 + i * 138)
    for a, b in (("vi", 0), ("vi", 1), ("at", 2), ("at", 3), ("ch", 4)):
        d.edge(a, f"r{b}", style=restyle(E_ORTH, endArrow="none"), exit_="0,0.4", entry="1,0.5")
    return d


def states() -> Diagram:
    d = Diagram("States of a session")
    S = lambda i, label, style, x, y, w=210, h=66: d.node(i, label, style=style, w=w, h=h, x=x, y=y)
    S("n", "New", S_TERMINAL, 40, 180, 130); S("w", "Watched\nbelief p grows or falls", S_PROCESS, 290, 180); S("b", "Baited\na bait is in the answer", S_PROCESS, 290, 40); S("d", "Diverted\nthe decoy answers", S_WARN, 640, 180); S("h", "Held\na change of others' rows", S_WARN, 640, 40)
    S("r", "Released by the operator", S_ACCENT, 290, 330); S("k", "Remembered after\na restart", S_DATA, 655, 326, 180, 74); S("j", "Named by the judge", S_EXTERNAL, 960, 185, 180, 56)
    d.edge("n", "w", "first request", exit_="1,0.5", entry="0,0.5"); d.edge("w", "b", "middle belief", exit_="0.3,0", entry="0.3,1"); d.edge("b", "w", "ignored", exit_="0.75,1", entry="0.75,0"); d.edge("b", "h", "", exit_="1,0.5", entry="0,0.5", style=restyle(E_DASH, endArrow="none")); d.edge("w", "d", "p high, or a secret\nof the decoy", exit_="1,0.5", entry="0,0.5")
    d.edge("h", "d"); d.edge("d", "k"); d.edge("d", "r", "a mistake", exit_="0,0.85", entry="1,0.5"); d.edge("r", "w", exit_="0.5,0", entry="0.5,1"); d.edge("d", "j", "a day later", exit_="1,0.5", entry="0,0.5")
    return d


def packages() -> Diagram:
    d = Diagram("Packages")
    groups = (("adf/proxy", 40, 40, ("proxy.py\nthe order of things", "containment.py\nRules 1 and 2", "ownview.py\nown view", "trial.py\nchanges on a copy", "session.py\nwho is it?", "clock.py  etag.py")), ("adf/decoy", 420, 40, ("twin.py\nthe plan of a copy", "mixed.py\nshared words", "let_in.py\npeople let in", "live.py\nthe running database", "livedb.py\nthe portal's decoy", "observed.py\nwhat was shown")),
              ("adf/protect", 800, 40, ("learn.py  check", "serve.py  watch", "breach.py", "judge.py", "teach.py  trace.py", "postgres.py  mariadb.py")))
    for k, (title, x, y, files) in enumerate(groups):
        d.node(f"g{k}", title, style=restyle(S_GROUP, fontSize=13), w=330, h=300, x=x, y=y)
        for i, f in enumerate(files):
            d.node(f"g{k}f{i}", f, style=S_PROCESS, w=146, h=62, x=x + 14 + (i % 2) * 156, y=y + 46 + (i // 2) * 80)
    d.node("f", "adf/features, adf/meter, adf/policy, adf/bait\nsemester 7: frozen", style=S_EXTERNAL, w=330, h=58, x=40, y=400)
    d.node("l", "adf/logstore.py, adf/freeze.py\nlog and frozen artefacts", style=S_EXTERNAL, w=330, h=58, x=420, y=400)
    d.node("t", "tools/*_eval.py, tests/\nevery number of this thesis", style=S_EXTERNAL, w=330, h=58, x=800, y=400)
    d.edge("g0", "f"); d.edge("g1", "l"); d.edge("t", "g2"); d.edge("g0", "g1", exit_="1,0.5", entry="0,0.5"); d.edge("g2", "g1", exit_="0,0.5", entry="1,0.5")
    return d


def deployment() -> Diagram:
    d = Diagram("Where everything runs")
    d.node("g", "One computer of the operator", style=restyle(S_GROUP, fontSize=13), w=870, h=420, x=310, y=40)
    d.node("v", "Internet", style=S_EXTERNAL, w=170, h=66, x=40, y=207)
    d.node("p", "serve\none process, one port", style=S_PROCESS, w=200, h=90, x=350, y=195)
    for i, (label, style, y) in enumerate((("The application, as it is\nno port to the outside", S_WARN, 90), ("Copy 1: invented people\nanswers readers", S_ACCENT, 180), ("Copy 2: for whoever is caught", S_ACCENT, 270), ("Copy 3: the real data, for trials;\nanswers nobody", S_WARN, 360))):
        d.node(f"a{i}", label, style=style, w=250, h=62, x=640, y=y)
        d.edge("p", f"a{i}", exit_=f"1,{0.2 + 0.2 * i:.2f}", entry="0,0.5")
    d.node("s", "The real database", style=S_DATA, w=190, h=70, x=960, y=86); d.node("l", "Log, settings,\nwho was caught", style=S_DATA, w=190, h=74, x=355, y=355)
    d.edge("v", "p", exit_="1,0.5", entry="0,0.5"); d.edge("a0", "s", exit_="1,0.5", entry="0,0.5"); d.edge("p", "l")
    return d


def records() -> Diagram:
    d = Diagram("What is stored")
    box = BASE + "align=left;spacingLeft=10;verticalAlign=top;spacingTop=6;fillColor=#ffffff;strokeColor=#6c8ebf;"
    E = lambda i, title, lines, x, y, h: d.node(i, title + "\n" + "\n".join(lines), style=box, w=270, h=h, x=x, y=y)
    E("rec", "RECORD (log, one per request)", ["request: method, path, body", "session: id, token without signature", "detector: features, p", "decision: action, reason", "run: seed of the copies, notes", "hash of the record before"], 40, 40, 150)
    E("ses", "SESSION", ["id", "accounts it has proven", "values it has been shown", "diverted, and why"], 400, 40, 112)
    E("own", "OWN (one person)", ["ref: key in the table of people", "names", "pairs: real value, stand-in"], 760, 40, 96)
    E("plan", "PLAN OF THE COPY", ["table of people", "column: keep, replace, mixed", "whose is a row"], 760, 220, 96)
    E("lea", "LEARNT (one site)", ["how to sign in", "public pages, closed pages", "questions and answers", "holes found"], 400, 220, 112)
    E("ver", "VERDICT (judge, breach)", ["session, first request", "people, columns", "complete, or not"], 40, 260, 96)
    d.edge("rec", "ses", "n to 1", exit_="1,0.3", entry="0,0.4"); d.edge("ses", "own", "0..n", exit_="1,0.4", entry="0,0.46"); d.edge("own", "plan", "made by"); d.edge("lea", "plan", "declares", exit_="1,0.5", entry="0,0.58", label_dy=-6); d.edge("rec", "ver", "read by")
    return d


def protocol() -> Diagram:
    return flow("How every number was obtained", [
        [("a", "x", "An idea, tried once and thrown away")], [("b", "p", "Write down: what is measured, what must come out,\nwhat would count as failure", 380, 58)], [("c", "p", "Build it, off by default, with tests")], [("d", "p", "Development seeds: measure, repair,\nkeep the first run beside the last", 330, 58)],
        [("e", "p", "Rehearse everything small,\nthen commit and tag the code")], [("f", "p", "Run once on seeds nobody has used;\nthe program refuses other code or a second run", 370, 58)], [("g", "d", "A goal missed,\nor a fault?", 210, 100)],
        [("h", "t", "Reported as it is, met or missed"), ("i", "w", "Reported as well. If the code changes:\nnew tag, new seeds, both results given", 290, 58)]],
        [("a", "b"), ("b", "c"), ("c", "d"), ("d", "e"), ("e", "f"), ("f", "g"), ("g", "h", "no", {"exit_": "0,0.5", "entry": "0.5,0"}), ("g", "i", "yes", {"exit_": "1,0.5", "entry": "0.5,0"})], vgap=40)


def two_worlds() -> Diagram:
    d = Diagram("Two worlds")
    d.node("q", "The same requests, among them\nright and wrong guesses", style=S_EXTERNAL, w=280, h=60, x=400, y=40)
    for k, (title, x, data) in enumerate((("World a", 60, "Database as it is"), ("World b", 620, "Every private value of others\nis another of the same form"))):
        d.node(f"g{k}", title, style=restyle(S_GROUP, fontSize=13), w=400, h=250, x=x, y=150)
        d.node(f"d{k}", data, style=S_DATA, w=230, h=72, x=x + 85, y=195)
        d.node(f"p{k}", "Proxy with own view, and\nthe same invented copy", style=S_PROCESS, w=250, h=58, x=x + 75, y=315)
        d.edge(f"d{k}", f"p{k}")
        d.edge("q", f"g{k}", exit_=f"{k},0.5", entry="0.5,0")
    d.node("c", "Compare byte for byte, and the times", style=S_DECISION, w=300, h=110, x=390, y=450)
    d.edge("g0", "c", exit_="0.5,1", entry="0,0.5"); d.edge("g1", "c", exit_="0.5,1", entry="1,0.5")
    d.node("r", "One difference would mean: an answer\ndepends on others' private data", style=S_NOTE, w=300, h=56, x=390, y=600)
    d.edge("c", "r")
    return d


# ------------------------------------------------------------------ the pictures ----
UNIT = 0.0125                      # inches for one unit of draw.io
FONT, BOLD = FontProperties(family="DejaVu Sans"), FontProperties(family="DejaVu Sans", weight="bold")


def _wide(text: str, size: float, font: FontProperties) -> float:
    """How wide a text is, in units, set in `size` units."""
    return TextPath((0, 0), text, size=100, prop=font).get_extents().width * size / 100 if text.strip() else 0.0


def fitted(label: str, w: float, h: float, size: float, font: FontProperties) -> tuple[str, float]:
    """The label with a line broken only where it does not fit, and smaller only if it is too high then."""
    while True:
        lines = []
        for line in label.split("\n"):
            now = ""
            for word in line.split():
                if now and _wide(f"{now} {word}", size, font) > w:
                    lines.append(now)
                    now = word
                else:
                    now = f"{now} {word}".strip()
            lines.append(now)
        if (len(lines) * 1.28 * size <= h and all(_wide(x, size, font) <= w for x in lines)) or size < 7:
            return "\n".join(lines), size
        size -= 0.4


def _colour(style: dict, key: str, usual: str) -> str:
    v = style.get(key, usual)
    return v if v.startswith("#") else "none"


def draw_node(ax, n: dict) -> None:
    st, x, y, w, h = n["style"], n["x"], -n["y"] - n["h"], n["w"], n["h"]
    fill, line = _colour(st, "fillColor", "#ffffff"), _colour(st, "strokeColor", "#333333")
    font = BOLD if st.get("fontStyle") == "1" else FONT
    look = {"facecolor": fill, "edgecolor": line, "linewidth": 1.1, "zorder": 3}
    group, kind = fill == "none" and w > 200, st.get("shape", "")
    room, size, middle = (w - 14, h - 6), float(st.get("fontSize", 12)), (x + w / 2, y + h / 2)
    if w <= 2:                                   # a lifeline
        ax.plot([x + w / 2] * 2, [y, y + h], color=line, lw=1.1, ls=(0, (5, 4)), zorder=1)
        return
    if group:
        ax.add_patch(Rectangle((x, y), w, h, facecolor="none", edgecolor=line, linewidth=1.1, linestyle=(0, (5, 4)), zorder=0))
        text, size = fitted(n["label"], w - 16, 40, size, BOLD)
        ax.text(x + 9, y + h - 7, text, ha="left", va="top", fontproperties=BOLD, fontsize=size * UNIT * 72, color="#444444", zorder=6)
        return
    if "rhombus" in st:
        ax.add_patch(Polygon([(x + w / 2, y), (x + w, y + h / 2), (x + w / 2, y + h), (x, y + h / 2)], closed=True, **look))
        room = (w * 0.66, h * 0.6)
    elif "ellipse" in st:
        ax.add_patch(Ellipse(middle, w, h, **look))
        room = (w * 0.76, h * 0.72)
    elif kind.startswith("cylinder"):
        cap = 9
        ax.add_patch(Rectangle((x, y + cap / 2), w, h - cap, facecolor=fill, edgecolor="none", zorder=3))
        ax.add_patch(Ellipse((x + w / 2, y + cap / 2), w, cap, **look))
        ax.add_patch(Rectangle((x, y + cap / 2), w, h / 2, facecolor=fill, edgecolor="none", zorder=3))
        ax.add_patch(Ellipse((x + w / 2, y + h - cap / 2), w, cap, **look))
        for side in (x, x + w):
            ax.plot([side] * 2, [y + cap / 2, y + h - cap / 2], color=line, lw=1.1, zorder=4)
        middle, room = (x + w / 2, y + h / 2 - cap / 3), (w - 14, h - 2 * cap)
    elif kind == "umlActor":
        cx, head = x + w / 2, 9
        ax.add_patch(Circle((cx, y + h - head), head, facecolor="#ffffff", edgecolor="#333333", linewidth=1.3, zorder=3))
        for xs, ys in (((cx, cx), (y + h - 2 * head, y + 26)), ((cx - 17, cx + 17), (y + h - 34, y + h - 34)), ((cx, cx - 14), (y + 26, y)), ((cx, cx + 14), (y + 26, y))):
            ax.plot(xs, ys, color="#333333", lw=1.3, zorder=3)
        ax.text(cx, y - 8, n["label"], ha="center", va="top", fontproperties=BOLD, fontsize=12 * UNIT * 72, zorder=6)
        return
    elif st.get("rounded") == "1":
        ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle=f"round,pad=0,rounding_size={h / 2.2 if float(st.get('arcSize', 12)) > 40 else 7}", **look))
    else:
        ax.add_patch(Rectangle((x, y), w, h, **look))
    text, size = fitted(n["label"], *room, size, font)
    if st.get("align") == "left":
        top = st.get("verticalAlign") == "top"
        first, _, rest = text.partition("\n")
        at = y + h - 7 if top else middle[1]
        if top and rest and kind != "note":      # an entity: its name in bold, a line, its fields
            ax.text(x + 10, at, first, ha="left", va="top", fontproperties=BOLD, fontsize=size * UNIT * 72, zorder=6)
            ax.plot([x, x + w], [at - size * 1.45] * 2, color=line, lw=0.8, zorder=4)
            ax.text(x + 10, at - size * 1.75, rest, ha="left", va="top", fontproperties=FONT, fontsize=(size - 0.8) * UNIT * 72, linespacing=1.3, color="#333333", zorder=6)
        else:
            ax.text(x + 9, at, text, ha="left", va="top" if top else "center", fontproperties=font, fontsize=size * UNIT * 72, linespacing=1.3, zorder=6)
    else:
        ax.text(*middle, text, ha="center", va="center", fontproperties=font, fontsize=size * UNIT * 72, linespacing=1.25, zorder=6)


def _anchor(n: dict, a: str | None, b: str | None, other: dict) -> tuple[float, float, bool]:
    """Where a line meets a box, and whether it runs level there."""
    if a is None:
        below, above = other["y"] >= n["y"] + n["h"], other["y"] + other["h"] <= n["y"]
        a, b = (0.5, 1) if below else (0.5, 0) if above else (1, 0.5) if other["x"] > n["x"] else (0, 0.5)
    a, b = float(a), float(b)
    return n["x"] + a * n["w"], -(n["y"] + b * n["h"]), a in (0, 1)


def draw_edge(ax, e: dict, boxes: dict) -> None:
    s, t, st = boxes[e["src"]], boxes[e["dst"]], e["style"]
    (x1, y1, level1), (x2, y2, level2) = _anchor(s, st.get("exitX"), st.get("exitY"), t), _anchor(t, st.get("entryX"), st.get("entryY"), s)
    if abs(x1 - x2) < 1.5 or abs(y1 - y2) < 1.5:
        way = [(x1, y1), (x2, y2)]
    elif level1 and level2:
        way = [(x1, y1), ((x1 + x2) / 2, y1), ((x1 + x2) / 2, y2), (x2, y2)]
    elif level1:
        way = [(x1, y1), (x2, y1), (x2, y2)]
    elif level2:
        way = [(x1, y1), (x1, y2), (x2, y2)]
    else:
        way = [(x1, y1), (x1, (y1 + y2) / 2), (x2, (y1 + y2) / 2), (x2, y2)]
    colour, dashed = _colour(st, "strokeColor", "#4d4d4d"), st.get("dashed") == "1"
    ax.plot(*zip(*way, strict=True), color=colour, lw=1.15, ls=(0, (5, 4)) if dashed else "-", zorder=2, solid_joinstyle="round")
    if st.get("endArrow") != "none":
        ax.annotate("", xy=way[-1], xytext=way[-2], zorder=4, arrowprops={"arrowstyle": "-|>,head_width=0.22,head_length=0.42", "color": colour, "lw": 0.01, "shrinkA": 0, "shrinkB": 0})
    if e["label"]:
        (ax1, ay1), (ax2, ay2) = max(zip(way, way[1:], strict=False), key=lambda p: (abs(p[0][0] - p[1][0]) + abs(p[0][1] - p[1][1])))
        lies, size = abs(ay1 - ay2) < 1.5, float(st.get("fontSize", 10)) + 0.5
        text, size = fitted(e["label"], abs(ax1 - ax2) - 14 if lies else 170, 60, size, FONT) if lies else (e["label"], size)
        ax.text((ax1 + ax2) / 2, (ay1 + ay2) / 2 + (4 if lies else 0), text, ha="center", va="bottom" if lies else "center", fontproperties=FONT, fontsize=size * UNIT * 72, color="#333333", linespacing=1.2, zorder=7,
                bbox={"boxstyle": "square,pad=0.12", "facecolor": "white", "edgecolor": "none", "alpha": 0.9} if not lies else None)


def picture(file: Path, name: str) -> None:
    nodes, edges = read(file)
    boxes = {n["id"]: n for n in nodes}
    left, right = min(n["x"] for n in nodes), max(n["x"] + n["w"] for n in nodes)
    if any(n["style"].get("shape") == "umlActor" for n in nodes):
        left, right = left - 26, right + 30
    top, bottom = min(n["y"] for n in nodes), max(n["y"] + n["h"] for n in nodes) + (26 if any(n["style"].get("shape") == "umlActor" for n in nodes) else 0)
    fig = plt.figure(figsize=((right - left + 24) * UNIT, (bottom - top + 24) * UNIT))
    ax = fig.add_axes((0, 0, 1, 1))
    ax.set_xlim(left - 12, right + 12)
    ax.set_ylim(-bottom - 12, -top + 12)
    ax.axis("off")
    for e in edges:
        draw_edge(ax, e, boxes)
    for n in nodes:
        draw_node(ax, n)
    PICTURES.mkdir(parents=True, exist_ok=True)
    fig.savefig(PICTURES / f"dia-{name}.png", dpi=150, facecolor="white")
    fig.savefig(PICTURES / f"dia-{name}.pdf", metadata={"CreationDate": None})
    plt.close(fig)


DIAGRAMS = {f.__name__.replace("_", "-"): f for f in (overview, two_orders, questions, trust, architecture, request, the_copy, moved_visitor, own_view_read, change, one_clock, learn, mixing, databases, breach, judge, teaching, trace, retest, grows, lock, assistant,
                                                     context, data_flow, use_cases, states, packages, deployment, records, protocol, two_worlds)}


def main() -> None:
    names = [a for a in sys.argv[1:] if not a.startswith("--")] or list(DIAGRAMS)
    faults = 0
    for name in names:
        file = FILES / f"{name}.drawio"
        if "--lint" not in sys.argv and "--pictures" not in sys.argv:
            write(file, DIAGRAMS[name]())
        if "--lint" in sys.argv:
            for x in lint(file):
                faults += 1
                print(f"{name}: {x['msg']}")
        else:
            picture(file, name)
    if "--lint" in sys.argv:
        print(f"{faults} fault(s) in {len(names)} diagram(s)")


if __name__ == "__main__":
    main()
