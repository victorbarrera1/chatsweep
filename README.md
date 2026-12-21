# chatsweep

**Find the API keys, passwords, ID and card numbers you pasted into ChatGPT, Claude, Gemini, Claude Code and Codex, and get the exact list of chats to delete and keys to rotate.**

![chatsweep scans six months of chat exports and agent logs and lists the public link, the keys to rotate and the chats to delete](docs/demo.gif)

[![license: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
![python](https://img.shields.io/badge/python-3.10%2B-blue)
![dependencies](https://img.shields.io/badge/dependencies-0-brightgreen)
![offline](https://img.shields.io/badge/runs-offline-brightgreen)

People paste `.env` files into chats to debug them, type passwords into "why can't I log in?",
and let coding agents `cat` their config. Browser extensions can stop the next paste. Nothing tells you
what is already sitting in two years of history, in which chat, and which of those chats you once shared
by link. chatsweep reads the exports every app gives you and answers:

- **Which chats are shared by a public link** and hold something sensitive? Delete those links first.
  In 2025 a "discoverable" option put [thousands of shared ChatGPT chats in Google results](https://genaisecuritylab.com/incidents/chatgpt-shared-chats-indexed-by-google).
- **Which keys and passwords leaked?** One line per key, deduplicated across chats, with where to rotate it.
- **Which chats should I delete?** With the link to each chat, or the log file for Claude Code and Codex.

It never prints a full value: everything is masked (`sk-proj…nV`, `H***********! (13 characters)`,
`…6785`). Everything runs on your machine. No dependencies, no network.

## Install

```bash
pipx install git+https://github.com/victorbarrera1/chatsweep
```

`uv tool install git+https://github.com/victorbarrera1/chatsweep` works too. Python 3.10 or newer.

## Use it

1. Export your history:
   - **ChatGPT**: Settings → Data controls → Export data (`.zip`). Shared links come in the same file.
   - **Claude**: Settings → Privacy → Export data (`.zip` or `conversations.json`).
   - **Gemini**: [Google Takeout](https://takeout.google.com) → My Activity → Gemini Apps.
   - **Claude Code and Codex**: add `--local` to read `~/.claude/projects` and `~/.codex/sessions`.
2. Run chatsweep and write the checklist:

```bash
chatsweep ~/Downloads/chatgpt-export.zip ~/Downloads/claude-export.zip --local --report sweep.md
```

3. Work through `sweep.md`: delete the public links, rotate the keys, delete the chats, and finally delete
   the export files themselves, which hold every value in full.

```text
## 2. Rotate these keys and passwords

- [ ] OpenAI API key `sk-proj…nV` in "Invalid API key error" (ChatGPT). How: OpenAI platform → API keys → revoke.
- [ ] Anthropic API key `sk-ant-…pw` in "why does the build say the Anthropic key is missing?" (Claude Code). How: ...
```

Rotate before you delete. Deleting a chat removes it from your history; it does not undo the fact that the
key was sent to a server, or seen by anyone who opened a shared link.

## What it finds

| Kind | Examples | Checked how |
| --- | --- | --- |
| API keys and tokens | OpenAI, Anthropic, Stripe, GitHub, AWS, Google, Slack, Hugging Face, JWTs, private keys | Known key shapes |
| Passwords | `my password is …`, `contraseña: …`, `postgres://user:…@`, `DB_PASSWORD=…` in pasted config | Not a plain word, not code, not a placeholder |
| Payment | Card numbers, IBANs | Luhn check, mod-97 check |
| Identity numbers | Chilean RUT, Brazilian CPF, Spanish DNI, US SSN, passport numbers | Check digits, or a label next to the number |
| Contact details | E-mail addresses, phone numbers | Listed only with `--all` |

It reads every branch of a chat, including messages you edited away and replies you regenerated, because
the apps keep those on their servers. It also reads tool outputs, reasoning and files you attached: an agent
that ran `cat .env` leaks the key in its log even though you never typed it.

Documentation placeholders (`sk-...`, `your-api-key`, `AKIAIOSFODNN7EXAMPLE`, `changeme`) and addresses
at `example.com` are ignored.

## Options

```text
chatsweep [scan] PATH... [--local] [--source APP] [--since YYYY-MM-DD] [--all] [--current-branch]
                         [--report FILE] [--json]
```

- `--report FILE`: write a Markdown checklist with where to do each step.
- `--all`: also list chats that only hold e-mail addresses or phone numbers.
- `--source chatgpt`: only some apps (`chatgpt`, `claude`, `gemini`, `claude-code`, `codex`; repeatable).
- `--since`: only chats started on or after a date.
- `--current-branch`: only read what the app shows, not edited-away messages.
- `--json`: everything as data, still masked, with a fingerprint per value so you can match repeats.

chatsweep exits with status 1 when it finds a key, password, identity or card number, so you can use it in
a script.

## Limits

- Patterns miss things. A key with an unknown shape typed in prose, or a password with no "password" next to
  it, will not be found. Treat an empty report as "nothing obvious", not "nothing at all".
- Images, voice and files that the export does not include are not scanned.
- Gemini's Takeout has no link per chat; chatsweep tells you the prompt and the date to look for in My Activity.
- A large history takes a while: about 13 seconds for 23 MB of text in our tests.

## Similar tools

| | chatsweep | Paste-blocking browser extensions | Secret scanners for code (gitleaks, trufflehog) |
| --- | --- | --- | --- |
| Looks at what you already sent | yes | no, only new pastes | no |
| Reads ChatGPT, Claude, Gemini exports | yes | no | no |
| Reads Claude Code and Codex logs | yes | no | as plain files, no chat context |
| Tells you which chat and which shared link | yes | no | no |
| Identity and card numbers with check digits | yes | some | no |

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). New rules are welcome, each with a test that it fires and one that it
does not fire on ordinary text. Never paste a real key or a real export in an issue.

## License

[MIT](LICENSE)
