"""Command line: ``chatsweep [scan] EXPORT...``."""

from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

from . import __version__, exports
from .exports import SOURCES, default_local_paths, load
from .sweep import APP_NAMES, DELETE_HOW, UNSHARE_HOW, ChatResult, Sweep, counts, sweep

COMMANDS = ("scan",)
WIDTH = 104


class Style:
    def __init__(self, enabled: bool) -> None:
        self.enabled = enabled

    def _wrap(self, code: str, text: str) -> str:
        return f"\033[{code}m{text}\033[0m" if self.enabled else text

    def bold(self, text: str) -> str:
        return self._wrap("1", text)

    def dim(self, text: str) -> str:
        return self._wrap("2", text)

    def green(self, text: str) -> str:
        return self._wrap("32", text)

    def yellow(self, text: str) -> str:
        return self._wrap("33", text)

    def red(self, text: str) -> str:
        return self._wrap("31", text)


def _style(stream) -> Style:
    if os.environ.get("NO_COLOR") or os.environ.get("TERM") == "dumb":
        return Style(False)
    return Style(bool(os.environ.get("FORCE_COLOR")) or (hasattr(stream, "isatty") and stream.isatty()))


def _date(value: str) -> datetime:
    try:
        return datetime.fromisoformat(value).replace(tzinfo=timezone.utc)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"not a date (use YYYY-MM-DD): {value}") from exc


def _cut(text: str, width: int) -> str:
    text = " ".join(text.split())
    return text if len(text) <= width else text[: width - 1] + "…"


def _cut_left(text: str, width: int) -> str:
    return text if len(text) <= width else "…" + text[-(width - 1) :]


def _day(chat: ChatResult) -> str:
    created = chat.conversation.created
    return created.strftime("%Y-%m-%d") if created else "          "


def _chat_line(chat: ChatResult, include_low: bool) -> str:
    labels = ", ".join(chat.labels(include_low))
    head = f"  {chat.app:<12}{_day(chat)}  {_cut(chat.title, 30):<32}"
    return head + _cut(labels, WIDTH - len(head))


def report(result: Sweep, include_low: bool, style: Style) -> str:
    apps = sorted({c.conversation.source for c in result.chats}, key=lambda s: list(APP_NAMES).index(s) if s in APP_NAMES else 99)
    lines = [
        style.green(
            f"chatsweep · {result.scanned:,} chats, {result.messages:,} messages"
            + (f" · findings in {', '.join(APP_NAMES.get(a, a) for a in apps)}" if apps else "")
        )
    ]
    if not result.chats:
        lines += ["", "Nothing found: no keys, passwords, identity numbers or contact details."]
        return "\n".join(lines)

    if result.shared:
        lines += ["", style.red(f"Shared by public link ({len(result.shared)}): anyone with the link can read these")]
        for chat in result.shared:
            lines.append(_chat_line(chat, True))
            if chat.conversation.share_url:
                lines.append(" " * 24 + style.dim(chat.conversation.share_url))

    secrets = result.secrets
    if secrets:
        lines += ["", style.red(f"Keys and passwords to rotate ({len(secrets)}): deleting the chat does not undo the leak")]
        for secret in secrets:
            first = secret.chats[0]
            more = f" and {len(secret.chats) - 1} more" if len(secret.chats) > 1 else ""
            place = f'in "{_cut(first.title, 26)}" ({first.app}){more}'
            lines.append(f"  {secret.hit.label:<33}{_cut(secret.hit.masked, 31):<33}{place}")

    identity = [c for c in result.to_delete if any(f.hit.group == "identity" for f in c.findings)]
    if identity:
        lines += ["", style.yellow(f"Identity or payment details ({len(identity)} {'chat' if len(identity) == 1 else 'chats'})")]
        for chat in identity:
            found = [f"{f.hit.label} {f.hit.masked}" for f in chat.findings if f.hit.group == "identity"]
            lines.append(f"  {chat.app:<12}{_cut(chat.title, 30):<32}{_cut(', '.join(found), WIDTH - 46)}")

    lines += ["", style.yellow(f"Chats to delete ({len(result.to_delete)})")]
    for chat in result.to_delete:
        lines.append(_chat_line(chat, include_low))
        lines.append(" " * 24 + style.dim(_cut_left(chat.location, WIDTH - 24)))

    contact = result.contact_only
    if contact and include_low:
        lines += ["", style.dim(f"Only contact details ({len(contact)})")]
        lines += [_chat_line(c, True) for c in contact]
    elif contact:
        lines += ["", style.dim(f"{len(contact)} more chats only hold e-mail addresses or phone numbers. Add --all to list them.")]

    lines += [
        "",
        style.dim("Next: rotate the keys, delete the links and the chats, then delete the export files too."),
        style.dim("--report FILE writes all of this as a checklist with where to do each step."),
    ]
    return "\n".join(lines)


def checklist(result: Sweep, include_low: bool) -> str:
    out = ["# chatsweep checklist", ""]
    out.append(f"{result.scanned} chats scanned. Values are masked: this file is safe to keep, but the exports you scanned are not.")
    if result.shared:
        out += ["", "## 1. Delete the public links", "", f"Where: {UNSHARE_HOW}.", ""]
        for chat in result.shared:
            link = chat.conversation.share_url or chat.location
            out.append(f"- [ ] {chat.title} ({chat.app}, {_day(chat).strip()}): {link}")
    secrets = result.secrets
    if secrets:
        out += ["", "## 2. Rotate these keys and passwords", "", "Do this first if you can: deleting a chat does not unsee it.", ""]
        for secret in secrets:
            chats = ", ".join(f'"{c.title}" ({c.app})' for c in secret.chats)
            out.append(f"- [ ] {secret.hit.label} `{secret.hit.masked}` in {chats}. How: {secret.rotate}.")
    rows = result.chats if include_low else result.to_delete
    out += ["", "## 3. Delete these chats", ""]
    for chat in rows:
        how = DELETE_HOW.get(chat.conversation.source, "delete it in the app")
        wheres = sorted({f.where for f in chat.findings})
        out.append(
            f"- [ ] {chat.title} ({chat.app}, {_day(chat).strip()}): {', '.join(chat.labels(include_low))}"
            f" ({'; '.join(wheres)}). {chat.location} ({how})"
        )
    out += ["", "## 4. Delete the export files", "", "They hold every value above in full.", ""]
    return "\n".join(out) + "\n"


def to_json(result: Sweep, include_low: bool) -> str:
    chats = result.chats if include_low else result.to_delete
    data = {
        "summary": counts(result),
        "secrets": [
            {
                "kind": s.hit.rule,
                "label": s.hit.label,
                "masked": s.hit.masked,
                "fingerprint": s.hit.fingerprint,
                "rotate": s.rotate,
                "chats": [c.conversation.id for c in s.chats],
            }
            for s in result.secrets
        ],
        "chats": [
            {
                "source": c.conversation.source,
                "id": c.conversation.id,
                "title": c.title,
                "created": c.conversation.created.isoformat() if c.conversation.created else None,
                "url": c.conversation.url,
                "shared": c.conversation.shared,
                "share_url": c.conversation.share_url,
                "file": c.conversation.origin,
                "findings": [
                    {
                        "kind": f.hit.rule,
                        "label": f.hit.label,
                        "group": f.hit.group,
                        "severity": f.hit.severity,
                        "masked": f.hit.masked,
                        "fingerprint": f.hit.fingerprint,
                        "where": f.where,
                    }
                    for f in c.findings
                ],
            }
            for c in chats
        ],
    }
    return json.dumps(data, indent=2, ensure_ascii=False) + "\n"


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="chatsweep",
        description="Find API keys, passwords, ID and card numbers in your ChatGPT, Claude and Gemini exports and "
        "Claude Code and Codex logs, and get the list of chats to delete and keys to rotate.",
    )
    parser.add_argument("--version", action="version", version=f"chatsweep {__version__}")
    sub = parser.add_subparsers(dest="command")
    scan = sub.add_parser("scan", help="scan exports and logs (default)")
    scan.add_argument("paths", nargs="*", help="export files, folders or .zip archives")
    scan.add_argument("--local", action="store_true", help="also read Claude Code and Codex logs on this machine")
    scan.add_argument("--source", action="append", choices=SOURCES, help="only these apps (repeatable)")
    scan.add_argument("--since", type=_date, metavar="DATE", help="only chats started on or after this date")
    scan.add_argument("--all", action="store_true", help="also list chats that only hold e-mail addresses or phone numbers")
    scan.add_argument("--current-branch", action="store_true", help="only read the branch of each chat the app shows")
    scan.add_argument("--report", type=Path, metavar="FILE", help="write a Markdown checklist to FILE")
    scan.add_argument("--json", action="store_true", help="print JSON instead of a report")
    return parser


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] not in COMMANDS and argv[0] not in ("-h", "--help", "--version"):
        argv.insert(0, "scan")
    args = _parser().parse_args(argv)
    if args.command is None:
        _parser().print_help()
        return 0
    paths = list(args.paths) + ([str(p) for p in default_local_paths()] if args.local else [])
    if not paths:
        raise SystemExit("chatsweep: give an export file or folder, or use --local. Try: chatsweep --help")
    exports.ALL_BRANCHES = not args.current_branch
    try:
        loaded = load(paths, args.source)
    finally:
        exports.ALL_BRANCHES = False
    for warning in loaded.warnings:
        print(f"chatsweep: {warning}", file=sys.stderr)
    if not loaded.conversations:
        raise SystemExit("chatsweep: no conversations found in those files")
    result = sweep(loaded.conversations, args.since)
    if args.report:
        args.report.write_text(checklist(result, args.all), encoding="utf-8")
    if args.json:
        sys.stdout.write(to_json(result, args.all))
    else:
        print(report(result, args.all, _style(sys.stdout)))
        if args.report:
            print(f"Checklist written to {args.report}")
    return 1 if result.has_high else 0


if __name__ == "__main__":
    raise SystemExit(main())
