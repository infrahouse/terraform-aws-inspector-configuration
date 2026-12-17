#!/usr/bin/env python3
"""
Draw the module's architecture diagram, ``architecture.svg``, next to this file.

The diagram shows what the module configures: Inspector's scan types, each with its input and its
default, what turning each one on changes in the account, what the module has no input for, and where
findings go. It is written by hand, as SVG with real text, and needs only Python's standard library.

Usage::

    python docs/assets/architecture.py           # write architecture.svg
    python docs/assets/architecture.py --check   # exit 1 if architecture.svg is out of date

Change the diagram here, never in the SVG. ``SCAN_TYPES`` names the module's scan types, inputs and
defaults: keep it in step with ``locals.tf`` and ``variables.tf``.
"""

import argparse
import sys
import textwrap
from html import escape
from pathlib import Path
from typing import List, Optional, Tuple

OUTPUT = Path(__file__).resolve().with_name("architecture.svg")

WIDTH, HEIGHT = 1480, 1020
# The SVG keeps to the line length of the rest of the repository.
LINE_LENGTH = 120

INK = "#1f2938"
MUTED = "#546173"
LINE = "#9ca3b0"
PANEL = "#f4f5f7"
WHITE = "#ffffff"
BLUE_FILL, BLUE_LINE = "#dbebff", "#1c4fd9"
GREEN_FILL, GREEN_LINE = "#dbf7e6", "#14803d"

SANS = 'Inter, "Segoe UI", "Helvetica Neue", Helvetica, Arial, "Liberation Sans", sans-serif'
MONO = (
    '"DejaVu Sans Mono", Menlo, Consolas, "Liberation Mono", "Courier New", monospace'
)

# The scan types the module turns on or off: (label, Inspector's name, what it scans, input, whether it
# is on by default, what turning it on changes, how).
SCAN_TYPES = [
    (
        "Amazon EC2 scanning",
        "EC2",
        "instances: vulnerable packages, network reachability",
        "enable_ec2_scanning",
        True,
        "Systems Manager",
        ["gets associations that collect", "the instances' inventory"],
    ),
    (
        "Amazon ECR scanning",
        "ECR",
        "images in the private registry: vulnerable packages",
        "enable_ecr_scanning",
        True,
        "The private ECR registry",
        ["goes from basic scanning", "to enhanced scanning"],
    ),
    (
        "Lambda standard scanning",
        "LAMBDA",
        "functions and layers: vulnerable dependencies",
        "enable_lambda_scanning",
        True,
        "CloudTrail",
        ["gets a service-linked channel", "for Inspector"],
    ),
    (
        "Lambda code scanning",
        "LAMBDA_CODE",
        "functions' own code; needs LAMBDA; not in every Region",
        "enable_lambda_code_scanning",
        False,
        "Inspector's findings",
        ["can include snippets of", "the functions' code"],
    ),
]

# What the module has no input for: (label, detail).
NO_INPUT = [
    ("EC2 scan mode", "hybrid or agent-based"),
    ("ECR re-scan durations", "how long images are monitored"),
    ("EC2 deep inspection", "its package paths"),
    ("Suppression rules", "which findings are hidden"),
    ("Machine image scanning", "the module leaves it as it is"),
    ("Code Security", "the module turns it off"),
]

# Where Inspector's findings go: (destination, lines of detail).
DESTINATIONS = [
    ("Inspector", ["console and API"]),
    ("EventBridge", ["events for findings"]),
    ("Security Hub", ["when it is on in the same", "account and Region"]),
]


class Drawing:
    """An SVG document built element by element."""

    def __init__(self, width: int, height: int, title: str, description: str) -> None:
        """
        Start a drawing on a white background.

        :param width: Width of the drawing, in pixels.
        :param height: Height of the drawing, in pixels.
        :param title: Short name of the drawing, for screen readers.
        :param description: What the drawing shows, for screen readers.
        """
        self._lines: List[str] = []
        self._element(
            "svg",
            [
                'xmlns="http://www.w3.org/2000/svg"',
                f'width="{width}"',
                f'height="{height}"',
                f'viewBox="0 0 {width} {height}"',
                'role="img"',
                'aria-labelledby="title desc"',
            ],
            close=False,
        )
        self._element("title", ['id="title"'], title)
        self._lines.append('<desc id="desc">')
        self._lines.extend(textwrap.wrap(escape(description), LINE_LENGTH - 4))
        self._lines.append("</desc>")
        self._lines.extend(
            [
                "<style>",
                f"text {{ font-family: {SANS}; }}",
                f".mono {{ font-family: {MONO}; }}",
                "</style>",
            ]
        )
        self._element(
            "rect", [f'width="{width}"', f'height="{height}"', f'fill="{WHITE}"']
        )

    def _element(
        self,
        name: str,
        attributes: List[str],
        content: Optional[str] = None,
        close: bool = True,
    ) -> None:
        """
        Add an element, breaking it between attributes so that no line passes ``LINE_LENGTH``.

        Text content is never broken or padded: whitespace there would move the text.

        :param name: The element's name.
        :param attributes: Its attributes, each as ``name="value"``.
        :param content: Its text content, or None for an element with none.
        :param close: False to leave the element open, as the root element is until ``svg()``.
        :raises ValueError: If an attribute or the content can't fit a line.
        """
        if content is not None:
            ending = f">{escape(content)}</{name}>"
        else:
            ending = "/>" if close else ">"
        lines: List[str] = []
        current = f"<{name}"
        for attribute in attributes:
            if len(current) + 1 + len(attribute) > LINE_LENGTH:
                lines.append(current)
                current = "  " + attribute
            else:
                current += " " + attribute
        if len(current) + len(ending) > LINE_LENGTH:
            lines.append(current)
            current = "  " + ending
        else:
            current += ending
        lines.append(current)
        too_long = [line for line in lines if len(line) > LINE_LENGTH]
        if too_long:
            raise ValueError(
                f"Can't fit {LINE_LENGTH} characters: {too_long[0]!r}. Shorten the text."
            )
        self._lines.extend(lines)

    def box(
        self,
        box: Tuple[int, int, int, int],
        fill: str,
        line: str,
        radius: int = 14,
        width: float = 2.5,
        dashed: bool = False,
    ) -> None:
        """
        Draw a rounded rectangle.

        :param box: Left, top, width and height.
        :param fill: Fill color.
        :param line: Border color.
        :param radius: Corner radius.
        :param width: Border width.
        :param dashed: Whether the border is dashed.
        """
        left, top, box_width, box_height = box
        attributes = [
            f'x="{left}"',
            f'y="{top}"',
            f'width="{box_width}"',
            f'height="{box_height}"',
            f'rx="{radius}"',
            f'fill="{fill}"',
            f'stroke="{line}"',
            f'stroke-width="{width}"',
        ]
        if dashed:
            attributes.append('stroke-dasharray="9 6"')
        self._element("rect", attributes)

    def text(
        self,
        left: int,
        baseline: int,
        content: str,
        size: int = 18,
        bold: bool = False,
        color: str = INK,
        mono: bool = False,
        anchor: Optional[str] = None,
    ) -> None:
        """
        Draw one line of text.

        :param left: Where the text starts, or its middle or end, depending on ``anchor``.
        :param baseline: The text's baseline.
        :param content: The text.
        :param size: Font size, in pixels.
        :param bold: Whether the text is bold.
        :param color: Text color.
        :param mono: Whether to use the monospace font, for names from the code.
        :param anchor: ``middle`` or ``end`` to center the text on ``left`` or end it there.
        """
        attributes = [
            f'x="{left}"',
            f'y="{baseline}"',
            f'font-size="{size}"',
            f'fill="{color}"',
        ]
        if bold:
            attributes.append('font-weight="700"')
        if mono:
            attributes.append('class="mono"')
        if anchor:
            attributes.append(f'text-anchor="{anchor}"')
        self._element("text", attributes, content)

    def arrow(self, start: int, end: int, height: int, color: str = INK) -> None:
        """
        Draw a horizontal arrow that points right.

        :param start: Where the arrow starts.
        :param end: Where its head ends.
        :param height: The arrow's vertical position.
        :param color: Arrow color.
        """
        self._element(
            "path",
            [
                f'd="M{start} {height} H{end - 12}"',
                f'stroke="{color}"',
                'stroke-width="4"',
                'fill="none"',
            ],
        )
        self._element("path", [f'd="M{end} {height} l-18 -9 v18 z"', f'fill="{color}"'])

    def svg(self) -> str:
        """
        Return the drawing.

        :return: The SVG document, ending with a newline.
        """
        return "\n".join(self._lines + ["</svg>"]) + "\n"


def render() -> str:
    """
    Draw the diagram.

    :return: The diagram as an SVG document.
    """
    drawing = Drawing(
        WIDTH,
        HEIGHT,
        "What the module configures",
        "Your Terraform applies the module in one AWS account and Region. The module turns four of "
        "Inspector's scan types on or off, each with an input: Amazon EC2, Amazon ECR and Lambda "
        "standard scanning, on by default, and Lambda code scanning, off by default. Turning EC2 "
        "scanning on adds SSM associations, ECR scanning changes the registry to enhanced scanning, "
        "and Lambda standard scanning adds a CloudTrail service-linked channel. The module has no "
        "input for the EC2 scan mode, the ECR re-scan durations, EC2 deep inspection, suppression "
        "rules, machine image scanning and Code Security. Findings go to Inspector, EventBridge and, "
        "when it is on, Security Hub.",
    )

    # Your Terraform, on the left.
    drawing.box((24, 24, 240, 170), PANEL, LINE)
    drawing.text(44, 66, "Your Terraform", size=24, bold=True)
    drawing.text(44, 102, 'module "inspector"', size=16, mono=True)
    drawing.text(44, 140, "one AWS account,", size=18, color=MUTED)
    drawing.text(44, 165, "one Region", size=18, color=MUTED)
    drawing.arrow(264, 312, 109)
    for line, content in enumerate(
        [
            "The module creates one",
            "resource, Inspector's",
            "enabler.",
            "",
            "An apply turns off each",
            "scan type whose input is",
            "false, even one turned on",
            "outside Terraform.",
            "",
            "A destroy turns Inspector",
            "off in the Region, unless",
            "machine image scanning",
            "is on.",
        ]
    ):
        if content:
            drawing.text(28, 236 + 25 * line, content, size=18, color=MUTED)

    # Inspector and its scan types, each with what turning it on changes.
    drawing.box((312, 24, 728, 922), WHITE, INK, radius=20, width=3)
    drawing.text(336, 70, "Amazon Inspector", size=30, bold=True)
    drawing.text(
        1016,
        70,
        "one state per account and Region",
        size=19,
        color=MUTED,
        anchor="end",
    )
    drawing.text(336, 110, "Scan types, each set by an input", size=18, color=MUTED)
    drawing.text(1100, 110, "What turning it on changes", size=22, bold=True)
    for index, (label, name, scans, variable, enabled, target, how) in enumerate(
        SCAN_TYPES
    ):
        top = 126 + 120 * index
        drawing.box(
            (332, top, 688, 108),
            BLUE_FILL if enabled else WHITE,
            BLUE_LINE,
            radius=10,
            width=2,
            dashed=not enabled,
        )
        drawing.text(350, top + 33, label, size=21, bold=True)
        drawing.text(
            1002, top + 32, name, size=16, mono=True, color=MUTED, anchor="end"
        )
        drawing.text(350, top + 60, scans, size=17, color=MUTED)
        drawing.text(350, top + 91, variable, size=18, mono=True)
        drawing.text(
            1002,
            top + 91,
            "on by default" if enabled else "off by default",
            size=18,
            color=MUTED,
            anchor="end",
        )
        drawing.arrow(1040, 1100, top + 54, color=GREEN_LINE)
        drawing.box((1100, top, 356, 108), GREEN_FILL, GREEN_LINE, radius=10, width=2)
        drawing.text(1118, top + 34, target, size=20, bold=True)
        for line, content in enumerate(how):
            drawing.text(1118, top + 62 + 23 * line, content, size=17, color=MUTED)

    # What the module has no input for.
    drawing.text(336, 642, "No input in the module", size=18, color=MUTED)
    for index, (label, detail) in enumerate(NO_INPUT):
        left = 332 + 350 * (index % 2)
        top = 656 + 92 * (index // 2)
        drawing.box((left, top, 338, 80), PANEL, LINE, radius=10, width=2)
        drawing.text(left + 18, top + 34, label, size=20, bold=True)
        drawing.text(left + 18, top + 60, detail, size=16, color=MUTED)

    # Where findings go, on the right.
    drawing.box((1100, 626, 356, 320), PANEL, LINE)
    drawing.text(1120, 668, "Findings go to", size=24, bold=True)
    drawing.arrow(1040, 1100, 786)
    top = 686
    for destination, details in DESTINATIONS:
        height = 44 + 22 * len(details)
        drawing.box((1116, top, 324, height), WHITE, LINE, radius=10, width=2)
        drawing.text(1134, top + 29, destination, size=20, bold=True)
        for line, detail in enumerate(details):
            drawing.text(1134, top + 52 + 22 * line, detail, size=16, color=MUTED)
        top += height + 10

    # The legend.
    drawing.box((312, 972, 34, 24), BLUE_FILL, BLUE_LINE, radius=6, width=2)
    drawing.text(356, 991, "on by default", size=18, color=MUTED)
    drawing.box((516, 972, 34, 24), WHITE, BLUE_LINE, radius=6, width=2, dashed=True)
    drawing.text(560, 991, "off by default", size=18, color=MUTED)
    drawing.box((720, 972, 34, 24), GREEN_FILL, GREEN_LINE, radius=6, width=2)
    drawing.text(764, 991, "what turning it on changes", size=18, color=MUTED)
    drawing.box((1040, 972, 34, 24), PANEL, LINE, radius=6, width=2)
    drawing.text(1084, 991, "outside the module's inputs", size=18, color=MUTED)
    return drawing.svg()


def main() -> int:
    """
    Write the diagram, or check that the committed one is up to date.

    :return: 0, or 1 when ``--check`` finds the committed diagram out of date.
    """
    parser = argparse.ArgumentParser(description=__doc__.strip().splitlines()[0])
    parser.add_argument(
        "--check",
        action="store_true",
        help="don't write: exit 1 if architecture.svg differs from what this script draws",
    )
    args = parser.parse_args()
    svg = render()
    if args.check:
        current = OUTPUT.read_text(encoding="utf-8") if OUTPUT.exists() else ""
        if current != svg:
            print(f"{OUTPUT.name} is out of date: run python {Path(__file__).name}")
            return 1
        return 0
    # newline="\n" keeps the file the same on every platform.
    with open(OUTPUT, "w", encoding="utf-8", newline="\n") as output:
        output.write(svg)
    print(f"Wrote {OUTPUT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
