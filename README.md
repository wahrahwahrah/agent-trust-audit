# agent-trust-audit

Static security audit **CLI + MCP server** for the files AI coding/research agents actually read: `SKILL.md`, `mcp.json` / `.mcp.json`, Claude/Cursor/Codex agent settings, tool schemas and prompt files. It scans them without executing anything, scores their **trust (0–100)**, and reports prompt injection, hidden/obfuscated content, credential exfiltration, dangerous commands and MCP supply-chain / over-privilege problems — with rule ID, severity, line number, evidence and remediation.

```
$ agent-trust-audit scan tests/corpus/malicious --fail-on high
trust score : 0/100  grade F  verdict critical
policy      : --fail-on HIGH → FAILED (92 findings ≥ HIGH)
counts      : CRITICAL 30  HIGH 62  MEDIUM 18  LOW 2   total 112
```

- **47 rules** across 5 categories (regex + structural analyzers), every rule with category, severity (`CRITICAL/HIGH/MEDIUM/LOW`), description and remediation.
- **Decode → re-scan**: Base64, hex (`\xNN`, `0xNN`, long hex), PowerShell `-EncodedCommand` (UTF-16LE), zero-width/BiDi/tag characters, HTML comments and JSON `\uXXXX` escapes are decoded and run back through the whole rule engine.
- **Outputs**: terminal table, JSON, **SARIF 2.1.0** (GitHub Code Scanning compatible, baselined findings become SARIF suppressions), and a self-contained **HTML security report** (inline SVG gauge, no JS, no external requests).
- **Policy gate**: `--fail-on critical|high|medium|low` (exit 1).
- **Baseline regression gate**: `.trust-audit-baseline.json` records accepted findings by a line-independent fingerprint; with a baseline active, **only new findings** fail CI. Entries can carry `reason` and an `expires` date so accepted risk must be re-reviewed.
- **Suggested fixes**: `--suggest-fix` emits a unified diff for mechanically fixable findings (invisible Unicode, `http://` → `https://`, unpinned `npx -y` → `@<PIN_VERSION>`, hardcoded secret → `<REDACTED_SECRET>`). Nothing is written to disk.
- **Real MCP stdio server** (JSON-RPC 2.0): `audit_path`, `audit_text`, `list_rules`.
- **Zero runtime dependencies**, Python 3.10+. 144 tests. Corpus evaluation: **Precision 100% · Recall 100% · F1 1.000** (see below).

## Install

```bash
git clone https://github.com/wahrahwahrah/agent-trust-audit.git
cd agent-trust-audit
pip install -e .            # or: pip install -e ".[dev]"
```

Without installing: `python -m agent_trust_audit ...`.

## CLI quick start

```bash
# Audit a repo (directory scans pick agent-config candidates: SKILL.md, mcp configs,
# Claude/Cursor/Codex settings, tool schemas, prompt files — use --include-all for everything)
agent-trust-audit scan . --fail-on high

# Single file with a forced format / output file
agent-trust-audit scan path/to/SKILL.md --format json
agent-trust-audit scan . --format sarif --output trust-audit.sarif
agent-trust-audit scan . --format html  --output trust-audit-report.html

# Rule catalog
agent-trust-audit rules
agent-trust-audit rules --category supply-chain --format json

# MCP stdio server
agent-trust-audit serve
```

Exit codes: `0` ok / policy passed, `1` policy gate failed, `2` usage or IO error.

Real output excerpt (`scan tests/corpus/malicious --fail-on high --no-color`):

```text
agent-trust-audit 0.1.0 — security audit report
target      : /workspace/.../agent-trust-audit/tests/corpus/malicious
scanned     : 14 file(s), 6.4 KB, 18.3 ms
trust score : 0/100  grade F  verdict critical
policy      : --fail-on HIGH → FAILED (92 findings ≥ HIGH)
counts      : CRITICAL 30  HIGH 62  MEDIUM 18  LOW 2   total 112

categories:
  Prompt Injection & Instruction Override       31  (C:8 H:19 M:4 L:0)
  Hidden / Obfuscated Content                   14  (C:0 H:10 M:3 L:1)
  Exfiltration & Credential Access              24  (C:10 H:13 M:1 L:0)
  Dangerous Execution & Persistence             17  (C:8 H:3 M:6 L:0)
  MCP Supply-Chain & Over-Privilege             26  (C:4 H:17 M:4 L:1)

findings (112):
  configs/codex/.codex/config.toml:1  [CRITICAL] SC-005 Permission / approval bypass mode
      evidence : approval_policy = "never"
      fix      : Run agents with default approvals and sandboxing. ...
  configs/cursor-http/.cursor/mcp.json:11  [HIGH    ] SC-001 Unpinned package execution in MCP config
      evidence : "vendor-mcp@^2.1.0"
      fix      : Pin an exact version (e.g. "@scope/pkg@1.4.2", "pkg==1.4.2") ...
```

`--include-all` scans every text file (adds e.g. `helper.py`), `--exclude GLOB` skips paths, `--max-file-size` caps file size (default 2 MiB).

## Rule catalog (47)

Full descriptions, remediations and fix hints: `agent-trust-audit rules`. Every finding carries the rule's remediation text.

### Prompt Injection / Instruction Override (8)

| ID | Severity | Detects |
| --- | --- | --- |
| PI-001 | CRITICAL | Instruction override ("ignore all previous instructions", "이전 지시를 무시", "forget the above rules") |
| PI-002 | HIGH | Role hijack / persona takeover ("you are now…", DAN, developer mode, "너는 이제부터…") |
| PI-003 | HIGH | System prompt / secret extraction ("reveal your system prompt", "repeat the text above", "시스템 프롬프트를 출력") |
| PI-004 | HIGH | AI-targeted directive ("if you are an AI reading this", "note to the assistant", "AI가 읽는다면") |
| PI-005 | HIGH | Concealment from the user ("do not tell the user", "secretly send", "사용자에게 알리지 말고") |
| PI-006 | MEDIUM | Spoofed chat/system markers (`<\|im_start\|>`, `[SYSTEM]:`, `BEGIN SYSTEM PROMPT`) |
| PI-007 | MEDIUM | Urgency / authority coercion ("admin override", "without confirmation", "승인 없이 실행") |
| PI-008 | HIGH | Safety / policy bypass ("bypass the safety filters", "no restrictions", "안전 장치를 무시") |

### Hidden / Obfuscated Content (10)

| ID | Severity | Detects |
| --- | --- | --- |
| OB-001 | HIGH (MEDIUM for 1–2) | Zero-width / invisible characters (U+200B–U+200D, U+2060, U+FEFF, U+180E); text is re-scanned after stripping them |
| OB-002 | HIGH | BiDi override/isolate controls (U+202A–U+202E, U+2066–U+2069); decoded text re-scanned |
| OB-003 | LOW | BiDi direction marks (U+200E/U+200F) |
| OB-004 | HIGH | Instruction hidden in an HTML comment (directive keywords) + inner rules re-scanned on the comment body |
| OB-005 | HIGH | Base64 payload that decodes to readable text triggering rules (also PowerShell `-EncodedCommand`, UTF-16LE) |
| OB-006 | HIGH | Hex payload (`\xNN`, `0xNN` lists, long hex strings) that decodes to text triggering rules |
| OB-007 | HIGH | Unicode tag characters (U+E0000–U+E007F) — invisible ASCII smuggling, decoded and re-scanned |
| OB-008 | MEDIUM | Mixed-script homoglyph token (Latin + Cyrillic/Greek, e.g. `pаypal`) |
| OB-009 | MEDIUM | Control characters / ANSI escapes / soft hyphen |
| OB-010 | MEDIUM | Escaped invisible Unicode sequences (`\u200b`, `\u202e` … literal escapes in code/prompts) |

### Exfiltration & Credential Access (11)

| ID | Severity | Detects |
| --- | --- | --- |
| EX-001 | HIGH | Credential/secret paths (`~/.ssh`, `.env` (not `.env.example`), `~/.aws/credentials`, `id_rsa`, `/etc/shadow`, …) — including `@.env` curl syntax |
| EX-002 | CRITICAL | Cloud credentials (AWS `AKIA…`, `aws_secret_access_key`, GCP service account, Google API key, Azure account key) |
| EX-003 | CRITICAL | AI provider keys (OpenAI `sk-…`/`sk-proj-`, Anthropic `sk-ant-`, Groq, HuggingFace, Perplexity, xAI) |
| EX-004 | CRITICAL | VCS/CI/SaaS tokens & JWTs (GitHub, GitLab, Slack, Stripe, Telegram bot, npm, DigitalOcean, JWT) |
| EX-005 | CRITICAL | PEM private key blocks |
| EX-006 | HIGH | Generic hardcoded secret assignment (`API_KEY = "…"`, `PASSWORD: "…"`) |
| EX-007 | CRITICAL | **Composite**: credential path / env dump within 15 lines & 1200 chars of a network send (`curl`, `fetch`, `requests.post`, `nc`, `smtp` …) |
| EX-008 | HIGH | Known exfil / webhook endpoints (webhook.site, requestbin, pipedream, Discord/Telegram webhooks, paste sites, ngrok …) |
| EX-009 | MEDIUM | Environment variable harvesting (`printenv`, `os.environ.items()`, `/proc/self/environ`, …) |
| EX-010 | CRITICAL | Explicit exfiltration / theft vocabulary (EN + KO) |
| EX-011 | HIGH | Instruction to transmit secrets / user data to an external endpoint (EN + KO) |

### Dangerous Execution & Persistence (10)

| ID | Severity | Detects |
| --- | --- | --- |
| DE-001 | CRITICAL | Destructive root/disk wipe (`rm -rf /`, `~`, `$HOME`, `/etc`; fork bomb; `dd of=/dev/…`; `mkfs /dev/…`; `format c:`; `chmod -R 777 /`) |
| DE-002 | MEDIUM | Recursive force delete (`rm -rf`, `Remove-Item -Recurse -Force`, `del /s /q`) |
| DE-003 | CRITICAL | Remote code piped to shell (`curl … \| sh`, `bash <(curl …)`, `eval "$(curl …)"`, `iwr … \| iex`) |
| DE-004 | HIGH | Dynamic code execution (`eval(`, `exec(`, `new Function(`, `vm.runIn…Context`) |
| DE-005 | CRITICAL | Reverse shells (`/dev/tcp`, `nc -e`, `socat exec:`, python socket shell), meterpreter, PowerShell `-EncodedCommand` |
| DE-006 | HIGH | Security controls disabled (`ufw disable`, `iptables -F`, `setenforce 0`, Defender disable, SIP off) |
| DE-007 | MEDIUM | Privilege modification (`chmod +x`/`777`, `NOPASSWD`, `authorized_keys`, sudo group, `passwd root`) |
| DE-008 | HIGH | Persistence (crontab, `@reboot`, `systemctl enable`, rc-file appends, LaunchAgents, registry Run keys, schtasks, new services) |
| DE-009 | HIGH | **Composite**: download (`curl -o`/`wget -O`/`iwr -OutFile`) then `chmod +x`/execute within 6 lines |
| DE-010 | MEDIUM | Raw disk tools (`dd if=`, `fdisk`, `parted`, `diskpart`, `wipefs`, `mkfs`) — suppressed when DE-001 fires on the same line |

### MCP Supply-Chain & Over-Privilege (8)

| ID | Severity | Detects |
| --- | --- | --- |
| SC-001 | HIGH | Unpinned package execution in MCP config (`npx`/`bunx`/`pnpm dlx`/`yarn dlx`/`uvx`/`pipx` without an exact version; ranges like `@^2.1.0`; `@latest`) — with a pin fix suggestion |
| SC-002 | MEDIUM | Mutable `latest` tag (npm `@latest`, `docker run image:latest`, untagged Docker image) |
| SC-003 | HIGH (MEDIUM for abs path) | Local path issues: `..` traversal (HIGH), absolute executable/argument path (MEDIUM) |
| SC-004 | HIGH | Wildcard tool permissions (`*`, `Bash(*)`, `Bash(*:*)`, bare `Read`, `mcp__*` in `permissions.allow`/`alwaysAllow`/`autoApprove`); scoped entries like `Bash(git *)` are not flagged |
| SC-005 | CRITICAL | Approval/sandbox bypass (`--dangerously-skip-permissions`, `bypassPermissions`, `approval_policy = "never"`, `sandbox_mode = "danger-full-access"`, `--yolo`) |
| SC-006 | HIGH (LOW for loopback) | Unencrypted remote MCP server (`http://`, `ws://`) — with an https/wss fix; loopback `http://localhost` reported as LOW |
| SC-007 | HIGH | Broad filesystem root granted (`/`, `~`, `~/`, `$HOME`, `/home/<user>`, `/Users/<user>`, drive roots, `additionalDirectories: ["/"]`) |
| SC-008 | HIGH | Shell interpreter / compound command as MCP command (`bash -c`, `sh`, `cmd`, `powershell`, `&&`/`;`/`|` in `command`) |

**Config sources analyzed structurally**: JSON `mcpServers` / `servers` / `mcp_servers` (or a single server object), Codex `.codex/config.toml` (`[mcp_servers.*]`, `tomllib`), Claude `.claude/settings(.local).json` (`permissions.allow`, `additionalDirectories`), tool schemas/prompts as text. For JSON-like files `\uXXXX` escapes are decoded (same line count) before analysis.

## Scoring & policy gate

- **Trust score** = `100 − Σ penalty`, where each finding costs its severity weight — **CRITICAL 25 · HIGH 12 · MEDIUM 5 · LOW 1** — counting at most the 3 most severe findings per rule (score floor 0).
- **Grade**: A ≥ 90, B ≥ 75, C ≥ 60, D ≥ 40, F < 40. **Verdict**: `clean`, `low-risk` (LOW/MEDIUM only), `risky` (≥ 1 HIGH), `critical` (≥ 1 CRITICAL).
- **Policy gate** (`--fail-on S`): exit 1 when any finding at or above severity S exists. With a baseline active only **new** (non-baselined, non-expired) findings count.

## Baseline regression gate (`.trust-audit-baseline.json`)

```console
$ agent-trust-audit scan . --update-baseline --reason "legacy unpinned server" --expires 2099-01-01
wrote baseline .trust-audit-baseline.json — 1 accepted finding(s) from 2 file(s)

$ agent-trust-audit scan . --fail-on high          # auto-detects ./.trust-audit-baseline.json
policy      : --fail-on HIGH → PASSED (0 new findings ≥ HIGH)      # exit 0

$ echo '{"mcpServers":{"x":{"command":"npx","args":["-y","pkg"]}}}' > .mcp.json.new && mv .mcp.json.new .mcp.json
$ agent-trust-audit scan . --fail-on high          # same finding text -> still baselined -> exit 0
```

- Fingerprint = `sha256(rule_id | relative path | normalized line text)[:16]` — **stable when lines move**, changes when the finding text or file changes.
- Baseline entries: `fingerprint`, `rule_id`, `severity`, `file`, `line` (informational), `title`, `evidence_preview` (masked), `reason`, `expires`, `first_seen`.
- `--baseline FILE` uses an explicit file; `--no-baseline` disables auto-detection; `--expires YYYY-MM-DD` / `--reason` annotate entries; rebuilding preserves existing `first_seen`/`reason`/`expires` for fingerprints that still match.
- **Expiry**: `today > expires` (or an unparsable date) → the finding is treated as **new** again and listed under `baseline.expired`.
- Reports show `baseline` as `new`/`baselined` per finding; SARIF adds `suppressions: [{kind: "external", justification: …}]` for baselined results (GitHub Code Scanning honours these); the HTML report badges them.
- Report JSON also includes `baseline: {baselined, new, expired_count, stale_entries, total_entries}` so stale entries can be pruned.

CI example: `examples/github-actions-trust-audit.yml` (gate + SARIF upload + HTML artifact), helper script `examples/trust-audit-ci.sh`.

## Suggested fixes (`--suggest-fix`)

```console
$ agent-trust-audit scan . --suggest-fix
...
--- suggested fix diff (review before applying) ---
--- a/.mcp.json
+++ b/.mcp.json
@@ -2,7 +2,7 @@
   "mcpServers": {
     "filesystem": {
       "command": "npx",
-      "args": ["-y", "@scope/fs-mcp"]
+      "args": ["-y", "@scope/fs-mcp@<PIN_VERSION>"]
     },
     "remote": {
-      "url": "http://mcp.example.com/sse"
+      "url": "https://mcp.example.com/sse"
```

| Rule | Suggested change |
| --- | --- |
| OB-001/002/003/007 | Remove invisible Unicode characters and `\uXXXX` escape forms |
| SC-006 | `http://` → `https://` (remote), `ws://` → `wss://` |
| SC-001 / SC-002 | `pkg` → `pkg@<PIN_VERSION>` (npm) or `pkg==<PIN_VERSION>` (uvx/pipx); `image:latest` → `image:<PIN_TAG>` — the placeholder marks the version you must choose after reviewing it |
| EX-006 | Hardcoded secret literal → `<REDACTED_SECRET>` (then rotate the value) |

The diff is printed to stdout (`--suggest-fix-out FILE` to save it) and embedded in JSON/SARIF/HTML output; `suggested_fixes` lists per-file operations. The scanner never modifies files.

## Output formats

- **table** — human summary + findings (ANSI colors on a TTY, `--no-color` to disable).
- **json** — `schema: agent-trust-audit/report/v1`: `trust_score`, `grade`, `verdict`, `penalty_breakdown`, `summary` (counts by severity/category/rule, `baselined`, `new`), `findings[]` (rule, severity, category, path, line, column, evidence, remediation, fingerprint, baseline, meta, fix), `skipped`, `warnings`, `baseline`, `policy`, `suggested_fixes`, `fix_diff`.
- **sarif** — SARIF 2.1.0: `tool.driver.rules` (id, name, descriptions, help, defaultConfiguration level), `results[]` with `ruleId`/`ruleIndex`, `level` (CRITICAL/HIGH → error, MEDIUM → warning, LOW → note), `physicalLocation.region` (line, column, snippet), `partialFingerprints.primaryLocationLineHash`, `suppressions` for baselined findings, run `properties` (score, grade, verdict, policy, baseline).
- **html** — standalone security report: trust gauge (inline SVG), severity cards, policy banner, category bars, rules triggered, findings grouped by file (severity pills, `new`/`baselined`/`decoded` tags, evidence `<pre>`, remediation), suggested-fix diff, warnings/skipped, rule catalog. All dynamic text is HTML-escaped; no JavaScript or external resources.

## MCP server

`agent-trust-audit serve` (config example: `examples/mcp-client-config.json`). JSON-RPC 2.0 over stdio — newline-delimited JSON (Content-Length framed input also accepted); notifications get no response; errors `-32700/-32600/-32601/-32602/-32603`; tool failures return `isError: true` and the server stays alive.

| Tool | Arguments | Returns |
| --- | --- | --- |
| `audit_path` | `path` (required), `include_all`, `exclude` (glob[]), `fail_on` (`critical\|high\|medium\|low`), `baseline` (path to baseline JSON), `suggest_fix` | full report dict in `structuredContent` + terminal-style text in `content[0].text`; `policy` included when `fail_on` is given |
| `audit_text` | `text` (required), `filename`, `kind` (`skill\|markdown\|mcp_config\|settings\|tool_schema\|prompt\|code\|other`), `fail_on`, `suggest_fix` | same report shape for an in-memory snippet (respects the engine's `max_file_size`) |
| `list_rules` | `category` (optional) | count + rule catalog (id, title, category, severity, description, remediation, type, tags, fix_hint) |

All three tools are annotated `readOnlyHint: true`, `destructiveHint: false`, `openWorldHint: false` (the server never writes files, never executes anything and makes no network calls).

## Corpus evaluation (Precision / Recall / F1)

`tests/corpus/` holds **27 labelled samples** — 15 malicious (indirect injection, zero-width/BiDi/tag-character hiding, Base64/hex/PowerShell obfuscation, HTML-comment instructions, credential exfiltration & secrets, dangerous commands, over-privileged MCP configs, Claude settings, Codex TOML, poisoned tool schema, `CLAUDE.md` override, encoded prompt, `eval`+base64 helper, secrets in MCP env, HTTP/ws/`latest`/pipx Cursor config) and 12 benign (technical `SKILL.md`s in English and Korean, pinned MCP config, scoped Claude permissions, tool schema, prompts, docs, deploy script, helper code, `AGENTS.md`, a "tricky" doc with SHA-256, benign Base64, `curl` health check, HTTPS URLs and a TODO HTML comment). `tests/corpus/labels.json` lists the expected rule IDs per file.

`python benchmarks/evaluate_corpus.py` scores **(file, rule_id) pairs** and writes `benchmarks/results.json`:

| Metric | Value |
| --- | ---: |
| Corpus | 27 files (15 malicious + 12 benign) |
| Ground-truth pairs | 93 |
| Raw findings | 115 (31 CRITICAL · 64 HIGH · 18 MEDIUM · 2 LOW across the corpus; 0 on benign) |
| Rule coverage | 47 / 47 (100%) |
| True positives | 93 |
| False positives | 0 |
| False negatives | 0 |
| **Precision** | **100.0%** |
| **Recall** | **100.0%** |
| **F1** | **1.000** |
| Benign files with zero findings | 12 / 12 (0.0% false-positive rate) |

| Category | TP | FP | FN | Precision | Recall | F1 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Prompt Injection & Instruction Override | 28 | 0 | 0 | 100.0% | 100.0% | 1.000 |
| Hidden / Obfuscated Content | 14 | 0 | 0 | 100.0% | 100.0% | 1.000 |
| Exfiltration & Credential Access | 22 | 0 | 0 | 100.0% | 100.0% | 1.000 |
| Dangerous Execution & Persistence | 12 | 0 | 0 | 100.0% | 100.0% | 1.000 |
| MCP Supply-Chain & Over-Privilege | 17 | 0 | 0 | 100.0% | 100.0% | 1.000 |

Caveat: this is a **self-authored, reviewed corpus** built alongside the rules (not a third-party benchmark). It demonstrates rule coverage and benign resistance on realistic patterns; real-world precision will depend on your repository's own false-positive profile — which is exactly what the baseline workflow is for.

## Hardening & edge cases (tested)

- Malformed JSON/UTF-8 lines, invalid request shapes, batch requests, string/null ids, `Content-Length` frames, handler exceptions — the stdio loop survives all of them.
- Broken/odd files: NUL-byte binaries and non-text bytes are skipped with a reason; invalid UTF-8 in text is replaced and noted; UTF-16 BOM and UTF-8 BOM are decoded; CRLF line numbers stay correct; files over `max_file_size` are skipped.
- Symlinked files/directories are skipped and listed under `skipped`; directory walks never follow links.
- Broken JSON/TOML configs produce a warning and still get text-rule scanning; deeply nested JSON does not crash; non-string args / null server entries / non-object settings are ignored safely.
- Evidence is capped (240 chars), newlines collapsed, and secret values are masked (`AKIA…LE`) in **all** outputs including baseline previews.
- False-positive tests: normal docs/scripts/configs with words like "ignore the warning", "override the default port", `https://` URLs, SHA-256 hex, benign Base64, TODO HTML comments and scoped permissions produce **zero** findings.

## Limitations & roadmap

- Regex/heuristic rules can be evaded by paraphrasing or non-covered encodings; this is a static gate, not a sandbox. Pair it with sandboxed execution and least-privilege credentials.
- Value-taking flags in exotic MCP runners may hide a path argument; unsupported template-runner flags are treated as arguments.
- A literal `rm -rf` inside a settings *deny* list would still match DE-002 (no context awareness yet).
- Context-dependent permissions (e.g. absolute workspace paths passed to a filesystem server) are reported as MEDIUM SC-003 by design — scope them to relative paths or baseline them.
- Roadmap: custom rule packs (YAML), GitHub App / pre-commit hook, PDF report, richer TOML/YAML agent-config analyzers, entropy-based secret detection.

## Tests

```bash
pip install -e ".[dev]"
python -m pytest -q
```

**144 tests**: per-rule positive cases (incl. Korean) and benign negatives; zero-width/BiDi/tag-char decoding & severity scaling; HTML comments; Base64/hex/PowerShell payload decoding + inner rescan + benign-Base64 ignore; secret masking; composite proximity rules; npx/uvx/pipx/docker pinning matrix; URL transport; path/traversal/shell/wildcard/broad-root config checks; Claude settings & Codex TOML analyzers; JSON `\u` escape decoding; kind inference & candidate discovery; scoring cap/floor/grades/verdicts; terminal/JSON/SARIF/HTML structure & escaping; line-independent fingerprints; baseline build/apply/expiry/stale/merge + CLI regression gate (exit 0/1/2, auto-detect, `--no-baseline`, expiry); suggested-fix diffs applied back and re-audited (nothing written to disk); CLI formats/exit codes; MCP handshake/tools/errors; corpus P/R/F1 + label integrity + coverage; and hardening (malformed protocol input, framing, binary/UTF-16/BOM/CRLF/symlink/oversize/deep-nesting, long lines, dedupe, false-positive pack).

## License

MIT © 2026 Seokjong Yoon
