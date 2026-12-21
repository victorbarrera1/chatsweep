import importlib.util
import json
import re
from pathlib import Path

import pytest

from chatsweep import exports
from chatsweep.cli import main
from chatsweep.exports import Conversation, Message
from chatsweep.sweep import sweep

ROOT = Path(__file__).resolve().parents[1]
RAW = [
    r"sk-proj-\w{8}",
    r"AKIA[A-Z0-9]{16}",
    r"sk_live_\w{8}",
    r"ghp_\w{8}",
    r"sk-ant-api03-\w{8}",
    "Hunter2",
    "Tr0ub4dor",
    r"12\.345\.678",
    "4111 1111",
]


@pytest.fixture(scope="module")
def demo(tmp_path_factory):
    spec = importlib.util.spec_from_file_location("demo_exports", ROOT / "scripts" / "demo_exports.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    dest = tmp_path_factory.mktemp("exports")
    module.build(dest)
    return dest


def _args(demo):
    return [str(demo / name) for name in ("chatgpt-export.zip", "claude-export", "takeout", "claude-code", "codex")]


def test_report_lists_what_to_do(demo, capsys):
    code = main(_args(demo))
    out = capsys.readouterr().out
    assert code == 1
    assert "Shared by public link (1)" in out and "chatgpt.com/share/" in out
    assert "Keys and passwords to rotate (8)" in out
    assert "Chats to delete (7)" in out
    assert "session-env.jsonl" in out  # the key that an agent read from .env
    assert "Chilean RUT …6785" in out


def test_no_raw_value_leaves_the_tool(demo, tmp_path, capsys):
    checklist = tmp_path / "sweep.md"
    main(_args(demo) + ["--report", str(checklist), "--all"])
    main(_args(demo) + ["--json", "--all"])
    text = capsys.readouterr().out + checklist.read_text(encoding="utf-8")
    for pattern in RAW:
        assert not re.search(pattern, text), pattern


def test_json_and_checklist(demo, tmp_path, capsys):
    checklist = tmp_path / "sweep.md"
    main(_args(demo) + ["--json", "--report", str(checklist)])
    data = json.loads(capsys.readouterr().out)
    assert data["summary"]["chats_to_delete"] == 7
    assert data["summary"]["shared_links"] == 1
    kinds = {s["kind"] for s in data["secrets"]}
    assert {"openai-key", "anthropic-key", "stripe-key", "github-token", "aws-key-id", "aws-secret", "password", "url-password"} <= kinds
    agent = next(c for c in data["chats"] if c["source"] == "claude-code")
    assert agent["findings"][0]["where"] == "a tool output"
    text = checklist.read_text(encoding="utf-8")
    assert "## 1. Delete the public links" in text and "## 2. Rotate" in text and "- [ ] " in text


def test_since_and_source_filters(demo, capsys):
    main(_args(demo) + ["--source", "claude-code", "--json"])
    data = json.loads(capsys.readouterr().out)
    assert {c["source"] for c in data["chats"]} == {"claude-code"}
    main(_args(demo) + ["--since", "2026-11-01", "--json"])
    data = json.loads(capsys.readouterr().out)
    assert all(c["created"] >= "2026-11-01" for c in data["chats"])


def test_titles_are_masked():
    conv = Conversation(source="gemini", id="1", title="token is " + "gh" + "p_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8")
    conv.messages.append(Message(role="user", text=conv.title))
    result = sweep([conv])
    assert "ghp_" not in result.chats[0].title.replace("ghp_A1b…r8", "")


def test_clean_history_exits_zero(tmp_path, capsys):
    path = tmp_path / "conversations.json"
    path.write_text(
        json.dumps(
            [
                {
                    "uuid": "c1",
                    "name": "Plan a trip",
                    "chat_messages": [
                        {"uuid": "m1", "sender": "human", "text": "Plan three days in Lima", "created_at": "2026-12-01T10:00:00Z"}
                    ],
                }
            ]
        )
    )
    assert main([str(path)]) == 0
    assert "Nothing found" in capsys.readouterr().out


def test_every_branch_is_read(tmp_path, capsys):
    secret = "Pa55-word-" + "9137"
    mapping = {
        "root": {"id": "root", "message": None, "parent": None, "children": ["a", "b"]},
        "a": {
            "id": "a",
            "parent": "root",
            "children": [],
            "message": {
                "author": {"role": "user"},
                "create_time": 1,
                "content": {"content_type": "text", "parts": ["my password is " + secret]},
                "metadata": {},
            },
        },
        "b": {
            "id": "b",
            "parent": "root",
            "children": [],
            "message": {
                "author": {"role": "user"},
                "create_time": 2,
                "content": {"content_type": "text", "parts": ["never mind, how do I reset a router?"]},
                "metadata": {},
            },
        },
    }
    path = tmp_path / "conversations.json"
    path.write_text(json.dumps([{"conversation_id": "c1", "title": "Router", "create_time": 1, "current_node": "b", "mapping": mapping}]))
    assert main([str(path)]) == 1  # the edited-away message is still on the server
    assert main([str(path), "--current-branch"]) == 0
    assert exports.ALL_BRANCHES is False
    capsys.readouterr()
