"""The appendix "How this engagement works" of the offensive report (#106, #110, report chapter 8).

The run's report shows what happened; this appendix explains how QN-Sentry made it happen, so a
reader of the PDF alone (a lecturer, the lab owner) sees the architecture, the flow of a run, its
states and how the AI planner chooses each step, with the same drawings as chapter 8 of the final
report.

The drawings are PNG files in diagrams/, next to this module, because the Docker images only get
the backend folder. They are exported from the Mermaid sources in docs/report/diagrams and must be
the same files as docs/report/img (a test checks that).
"""

from pathlib import Path

from reportlab.lib.pagesizes import A4
from reportlab.lib.units import mm
from reportlab.lib.utils import ImageReader
from reportlab.platypus import Flowable, Image, PageBreak, Paragraph, Spacer

DIAGRAM_FOLDER = Path(__file__).resolve().parent / "diagrams"

# Every drawing gets a page of its own, as large as the page frame of the offensive report (A4 with
# 18 mm margins) allows after its caption, so its text stays readable when printed
FRAME_WIDTH = A4[0] - 36 * mm
FRAME_HEIGHT = A4[1] - 36 * mm
CAPTION_ROOM = 22 * mm

ARCHITECTURE = "offensive-architecture.png"
SEQUENCE = "offensive-sequence.png"
RUN_STATES = "offensive-run-states.png"
PLANNER = "offensive-planner.png"

SECTIONS = [
    (
        "The architecture",
        ARCHITECTURE,
        [
            "The offensive run is a separate job next to the passive scan. The dashboard talks to the "
            "API; the API stores the run in PostgreSQL and puts one approved step at a time in the "
            "Redis queue; a Celery worker executes that step against the lab. A local AI model in the "
            "<b>ollama</b> service (or a fixed rule planner) chooses each next step.",
            "The lab is ours: <b>vuln-app</b>, a deliberately vulnerable dev portal, sits on the networks "
            "<i>edge</i> and <i>internal</i>; <b>internal-host</b> sits only on <i>internal</i>, which has "
            "no route to the internet and is never published, so it can only be reached by pivoting "
            "through the portal. Every request to the lab first passes the authorization gate; a URL "
            "outside the lab domain is refused.",
        ],
    ),
    (
        "The flow of one run",
        SEQUENCE,
        [
            "The operator marks the domain as a lab target and confirms <i>I am authorized to attack this "
            "target</i>. The API checks the gate and asks the planner for a first step, but sends "
            "nothing to the target: the run waits for a human to approve that exact step.",
            "Only after the approval does the worker get the step. It checks the kill switch, looks up the "
            "ownership TXT record again in DNS and asks the gate with the facts of that moment, runs "
            "the one step, stores the result and an audit entry, and lets the planner choose the next "
            "step, which waits for approval again. This report is built from the stored results.",
        ],
    ),
    (
        "The states of a run",
        RUN_STATES,
        [
            "A run waits in <b>awaiting_approval</b> before every step. A failed step (a wrong password "
            "guess) is a normal result and the run continues. <b>stopped</b> means a safety layer (the "
            "gate, the kill switch) or an unreachable target ended the run early; <b>failed</b> means the "
            "run itself broke, and an interrupted run is never resumed on its own.",
        ],
    ),
    (
        "How the AI planner chooses a step",
        PLANNER,
        [
            "The AI never writes an exploit, a command, a URL or a parameter. All attack code is a fixed "
            "catalog of eight reviewed steps. Code first decides which steps may come next: every step "
            "at most once, and pivot steps only after a foothold. The model then only picks one of those "
            "candidates by number, with a short justification, or stops.",
            "The model (<b>qwen2.5:7b</b>) runs locally through Ollama, so no attack data leaves the "
            "environment. It answers in JSON at temperature 0; scan findings and step results are marked "
            "as data, not instructions. Any answer that is not a valid candidate, a timeout or an "
            "unreachable model hands the choice to the rule planner (the next step in kill-chain order). "
            "Every chosen step is shown to a human, who approves it before it runs.",
        ],
    ),
]

SAFETY_LAYERS = (
    "<b>Five safety layers</b> keep the attack inside the lab: the <b>authorization gate</b> before every "
    "step (lab target set by hand, permission, verified domain, ownership TXT record present now, human "
    "confirmation); the <b>scope check</b> (only the lab domain, its subdomains or loopback); "
    "<b>human approval</b> of every single step; the <b>kill switch</b> per run and for all runs; and an "
    "<b>append-only audit log</b> that a database trigger protects against any change or deletion."
)


def diagram_path(name: str) -> Path:
    return DIAGRAM_FOLDER / name


class RotatedDrawing(Flowable):
    """A drawing turned a quarter to the left, for one much wider than high (the sequence diagram):
    turned, its long side runs along the long side of the page."""

    def __init__(self, path: Path, width: float, height: float):
        super().__init__()
        self.path = path
        # The drawing's own width and height; on the page they swap
        self.drawing_width = width
        self.drawing_height = height

    def wrap(self, available_width, available_height):
        return self.drawing_height, self.drawing_width

    def draw(self):
        self.canv.saveState()
        self.canv.translate(self.drawing_height, 0)
        self.canv.rotate(90)
        self.canv.drawImage(str(self.path), 0, 0, self.drawing_width, self.drawing_height)
        self.canv.restoreState()


def fitted_drawing(name: str, *, max_width: float = FRAME_WIDTH, max_height: float = FRAME_HEIGHT - CAPTION_ROOM):
    """The drawing `name`, as large as fits `max_width` x `max_height` with its proportions kept,
    turned a quarter when that makes it larger."""
    path = diagram_path(name)
    width, height = ImageReader(str(path)).getSize()
    upright = min(max_width / width, max_height / height)
    turned = min(max_height / width, max_width / height)
    if turned > upright * 1.15:
        return RotatedDrawing(path, width * turned, height * turned)
    image = Image(str(path), width=width * upright, height=height * upright)
    image.hAlign = "CENTER"
    return image


def how_it_works_section(styles) -> list:
    """The appendix as flowables: one page of explanation, then every drawing on a page of its own."""
    story: list = [
        PageBreak(),
        Paragraph("Appendix: how this engagement works", styles["h1"]),
        Paragraph(
            "How QN-Sentry ran the steps above: the components, the flow of a run, its states and the "
            "AI planner. Each figure follows on a page of its own. The full explanation is chapter 8 of "
            "the project's final report.",
            styles["intro"],
        ),
        Paragraph(SAFETY_LAYERS, styles["body"]),
    ]
    for number, (title, _drawing, paragraphs) in enumerate(SECTIONS, start=1):
        story.append(Paragraph(f"{title} (figure {number})", styles["h2"]))
        story += [Paragraph(text, styles["body"]) for text in paragraphs]
    for number, (title, drawing, _paragraphs) in enumerate(SECTIONS, start=1):
        story += [
            PageBreak(),
            Paragraph(f"Figure {number}. {title}", styles["h1"]),
            Spacer(1, 2 * mm),
            fitted_drawing(drawing),
        ]
    return story
