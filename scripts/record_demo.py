"""Record the viveka-lab terminal session into an asciinema cast and an SVG."""

from __future__ import annotations

import json
import os
import pty
import select
import struct
import subprocess
import termios
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CAST = ROOT / "docs" / "demo" / "viveka-lab.cast"
SVG = ROOT / "docs" / "demo" / "viveka-lab.svg"
PROMPT = "viveka@viveka-lab:~$"
COMMANDS = (
    "gha-permission-audit --version\n",
    "gha-permission-audit planted/web/changed-files-tag.yml --fail-on none\n",
    'python -c "import urllib.request; urllib.request.urlretrieve('
    "'http://viveka-web:8080/changed-files-tag.yml', '/tmp/from-web.yml')\"\n",
    "gha-permission-audit /tmp/from-web.yml --fail-on none\n",
    "exit\n",
)


def main() -> int:
    CAST.parent.mkdir(parents=True, exist_ok=True)
    master, slave = pty.openpty()
    fcntl_winsize(slave)
    proc = subprocess.Popen(
        [
            "sudo",
            "-n",
            "docker",
            "compose",
            "-f",
            "lab/compose.yaml",
            "exec",
            "-it",
            "viveka-lab",
            "bash",
            "-i",
        ],
        stdin=slave,
        stdout=slave,
        stderr=slave,
        close_fds=True,
        cwd=ROOT,
    )
    os.close(slave)
    events: list[tuple[float, str]] = []
    started = time.monotonic()

    def pull(until: float) -> None:
        while time.monotonic() < until:
            ready, _, _ = select.select([master], [], [], 0.2)
            if master not in ready:
                continue
            try:
                chunk = os.read(master, 65536)
            except OSError:
                return
            if not chunk:
                return
            events.append((time.monotonic() - started, chunk.decode("utf-8", "replace")))

    pull(time.monotonic() + 6)
    for command in COMMANDS:
        os.write(master, command.encode())
        pull(time.monotonic() + 8)
    proc.wait(timeout=10)
    try:
        os.close(master)
    except OSError:
        pass
    text = "".join(chunk for _, chunk in events)
    if PROMPT not in text or "GHA-PIN-001" not in text:
        raise SystemExit("demo recording did not contain the prompt and the pin finding")
    header = {
        "version": 2,
        "width": 100,
        "height": 28,
        "timestamp": int(time.time()),
        "title": "viveka-lab",
        "env": {"SHELL": "/bin/bash", "TERM": "xterm-256color"},
    }
    lines = [json.dumps(header, separators=(",", ":"))]
    for offset, chunk in events:
        lines.append(json.dumps([round(offset, 3), "o", chunk], separators=(",", ":")))
    CAST.write_text("\n".join(lines) + "\n", encoding="utf-8")
    SVG.write_text(render_svg(visible(text)), encoding="utf-8")
    return 0


def _wrap(rows: list[str], width: int) -> list[str]:
    wrapped: list[str] = []
    for row in rows:
        if len(row) <= width:
            wrapped.append(row)
            continue
        while len(row) > width:
            wrapped.append(row[:width])
            row = row[width:]
        wrapped.append(row)
    return wrapped


def fcntl_winsize(fd: int) -> None:
    import fcntl

    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", 28, 100, 0, 0))


def visible(text: str) -> str:
    """Replay the few controls this session uses and return the screen text."""
    rows: list[list[str]] = [[]]
    column = 0
    index = 0
    while index < len(text):
        char = text[index]
        if char == "\x1b":
            index += 1
            if index < len(text) and text[index] == "[":
                index += 1
                while index < len(text) and not ("@" <= text[index] <= "~"):
                    index += 1
                index += 1
            continue
        if char == "\r":
            column = 0
            index += 1
            continue
        if char == "\n":
            rows.append([])
            column = 0
            index += 1
            continue
        if char == "\b":
            column = max(column - 1, 0)
            index += 1
            continue
        if char < " ":
            index += 1
            continue
        row = rows[-1]
        if column < len(row):
            row[column] = char
        else:
            row.extend(" " * (column - len(row)))
            row.append(char)
        column += 1
        index += 1
    return "\n".join("".join(row).rstrip() for row in rows)


def render_svg(text: str) -> str:
    rows = _wrap(text.split("\n"), 96)
    if rows and rows[-1] == "":
        rows = rows[:-1]
    width = 96
    height = max(len(rows), 1)
    body: list[str] = []
    for row_index, row in enumerate(rows):
        clipped = row.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
        y = 28 + row_index * 18
        body.append(f'<text x="16" y="{y}" fill="#d7e0d2">{clipped[:width]}</text>')
    pixel_height = 24 + height * 18
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        f'<svg xmlns="http://www.w3.org/2000/svg" width="980" height="{pixel_height}" '
        'viewBox="0 0 980 '
        f'{pixel_height}">\n'
        '<rect width="100%" height="100%" fill="#121417"/>\n'
        "<style>text { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; "
        "font-size: 14px; }</style>\n" + "\n".join(body) + "\n</svg>\n"
    )


if __name__ == "__main__":
    raise SystemExit(main())
