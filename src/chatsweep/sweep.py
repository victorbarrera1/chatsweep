"""Run the detectors over whole conversations and decide what to do about each one."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime

from .detect import CONTACT, HIGH, SECRET, Hit, scan_text
from .exports import Conversation, Message

APP_NAMES = {"chatgpt": "ChatGPT", "claude": "Claude", "gemini": "Gemini", "claude-code": "Claude Code", "codex": "Codex"}

# Where to rotate each kind of key. Plain directions, no links: dashboards move.
ROTATE = {
    "openai-key": "OpenAI platform → API keys → revoke",
    "anthropic-key": "Claude Console → API keys → delete",
    "stripe-key": "Stripe Dashboard → Developers → API keys → roll key",
    "github-token": "GitHub → Settings → Developer settings → tokens → delete",
    "aws-key-id": "AWS IAM → Users → Security credentials → deactivate and delete",
    "aws-secret": "AWS IAM → Users → Security credentials → deactivate and delete",
    "google-key": "Google Cloud console → APIs & Services → Credentials → regenerate",
    "slack-token": "Slack app settings → regenerate the token",
    "huggingface-token": "Hugging Face → Settings → Access Tokens → invalidate",
    "private-key": "replace the key pair and remove the old public key wherever it is trusted",
    "jwt": "sign out of that session or revoke the token where it was issued",
    "url-password": "change the database or service password",
    "env-secret": "regenerate it in the service it belongs to",
    "password": "change the password, and anywhere else you reuse it",
}

DELETE_HOW = {
    "chatgpt": "open the chat → ⋯ → Delete",
    "claude": "open the chat → chat name menu → Delete",
    "gemini": "My Activity → Gemini Apps → delete that prompt",
    "claude-code": "delete the session file",
    "codex": "delete the session file",
}

UNSHARE_HOW = "ChatGPT → Settings → Data controls → Shared links → Manage → delete the link"


def where(message: Message) -> str:
    if message.kind == "attachment":
        return "a file you attached"
    if message.kind == "instructions":
        return "your custom instructions"
    if message.kind == "tool":
        return "a tool output"
    if message.kind == "reasoning":
        return "the assistant's reasoning"
    return "you wrote it" if message.role == "user" else "the assistant repeated it"


@dataclass
class Finding:
    hit: Hit
    where: str
    time: datetime | None


@dataclass
class ChatResult:
    conversation: Conversation
    findings: list[Finding] = field(default_factory=list)

    @property
    def high(self) -> list[Finding]:
        return [f for f in self.findings if f.hit.severity == HIGH]

    @property
    def title(self) -> str:
        """The chat title with any sensitive value in it masked: apps name chats after their first message."""
        title = self.conversation.title or "Untitled"
        for hit in scan_text(title):
            title = title.replace(hit.value, hit.masked)
        # A title cut from the first message can end in the start of a value the rules no longer recognise.
        for finding in self.findings:
            value = finding.hit.value
            for size in range(len(value), 5, -1):
                if value[:size] in title:
                    title = title.replace(value[:size], finding.hit.masked)
                    break
        return title

    @property
    def app(self) -> str:
        return APP_NAMES.get(self.conversation.source, self.conversation.source)

    @property
    def location(self) -> str:
        conv = self.conversation
        return conv.url or conv.origin or conv.id

    def labels(self, include_low: bool = True) -> list[str]:
        seen: list[str] = []
        for finding in self.findings:
            if (include_low or finding.hit.severity == HIGH) and finding.hit.label not in seen:
                seen.append(finding.hit.label)
        return seen


@dataclass
class Secret:
    hit: Hit
    chats: list[ChatResult] = field(default_factory=list)

    @property
    def rotate(self) -> str:
        return ROTATE.get(self.hit.rule, "change it where it was issued")


@dataclass
class Sweep:
    scanned: int
    messages: int
    chats: list[ChatResult]

    @property
    def shared(self) -> list[ChatResult]:
        """Chats someone can still open from a public link, with anything sensitive in them."""
        return [c for c in self.chats if c.conversation.shared]

    @property
    def to_delete(self) -> list[ChatResult]:
        return [c for c in self.chats if c.high]

    @property
    def contact_only(self) -> list[ChatResult]:
        return [c for c in self.chats if not c.high]

    @property
    def secrets(self) -> list[Secret]:
        found: dict[str, Secret] = {}
        for chat in self.chats:
            for finding in chat.findings:
                if finding.hit.group != SECRET:
                    continue
                secret = found.setdefault(finding.hit.fingerprint, Secret(finding.hit))
                if chat not in secret.chats:
                    secret.chats.append(chat)
        return list(found.values())

    @property
    def has_high(self) -> bool:
        return any(c.high for c in self.chats)


def _sort_key(chat: ChatResult):
    created = chat.conversation.created
    return (created.timestamp() if created else 0.0, chat.conversation.title)


def sweep(conversations: list[Conversation], since: datetime | None = None) -> Sweep:
    results: list[ChatResult] = []
    scanned = messages = 0
    for conv in conversations:
        if since and conv.created and conv.created < since:
            continue
        scanned += 1
        result = ChatResult(conv)
        seen: set[tuple[str, str]] = set()
        texts = [(conv.title, None)] if conv.title else []
        for message in conv.messages:
            if message.text:
                messages += 1
                texts.append((message.text, message))
        for text, message in texts:
            for hit in scan_text(text):
                key = (hit.rule, hit.fingerprint)
                if key in seen:
                    continue
                seen.add(key)
                place = where(message) if message else "the chat title"
                result.findings.append(Finding(hit, place, message.time if message else conv.created))
        if result.findings:
            results.append(result)
    results.sort(key=_sort_key)
    return Sweep(scanned=scanned, messages=messages, chats=results)


def counts(result: Sweep) -> dict[str, int]:
    return {
        "chats_scanned": result.scanned,
        "messages_scanned": result.messages,
        "chats_to_delete": len(result.to_delete),
        "shared_links": len(result.shared),
        "secrets_to_rotate": len(result.secrets),
        "chats_with_contact_details_only": len([c for c in result.contact_only if all(f.hit.group == CONTACT for f in c.findings)]),
    }
