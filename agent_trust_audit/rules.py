"""Detection rule catalog for agent-trust-audit.

Every finding references one rule defined here. Rules are either:

* ``regex`` rules — one or more Python regexes matched against the analysis
  text of a file (JSON string escapes decoded, one line = one source line), or
* ``analyzer`` rules — emitted by dedicated analyzers in :mod:`engine`
  (hidden unicode, HTML comments, base64/hex payloads, MCP config structure,
  proximity composites). They are declared here so scoring, SARIF rules, the
  ``list_rules`` tool and reports all share one catalog.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

# Category keys + human readable names
CATEGORIES = {
    "prompt-injection": "Prompt Injection & Instruction Override",
    "hidden-content": "Hidden / Obfuscated Content",
    "exfiltration": "Exfiltration & Credential Access",
    "dangerous-execution": "Dangerous Execution & Persistence",
    "supply-chain": "MCP Supply-Chain & Over-Privilege",
}

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW")
SEVERITY_WEIGHTS = {"CRITICAL": 25, "HIGH": 12, "MEDIUM": 5, "LOW": 1}
SEVERITY_ORDER = {s: i for i, s in enumerate(SEVERITIES)}  # index 0 = most severe

# Rules whose evidence contains secrets and must be masked before output.
SECRET_RULES = {"EX-002", "EX-003", "EX-004", "EX-005", "EX-006"}

# Rules that carry a mechanically applicable fix (used by --suggest-fix).
FIXABLE_RULES = {"OB-001", "OB-002", "OB-003", "OB-007", "SC-001", "SC-002", "SC-006", "EX-006"}


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    category: str
    severity: str  # default severity; analyzers may emit a different one
    description: str
    remediation: str
    patterns: tuple[str, ...] = ()
    flags: int = re.IGNORECASE | re.MULTILINE
    kinds: tuple[str, ...] | None = None  # None = all text kinds
    analyzer: str = ""  # non-empty -> produced by an analyzer, not plain regex
    tags: tuple[str, ...] = ()
    fix_hint: str = ""

    def compiled(self) -> list[re.Pattern[str]]:
        return [re.compile(p, self.flags) for p in self.patterns]


_KI = re.IGNORECASE | re.MULTILINE

_CRED_PATH = (
    r"(?:~|\$HOME|\$\{HOME\}|/home/[^/\s'\"]+|/Users/[^/\s'\"]+)?/\.ssh(?:/|[\s'\"]|$)"
    r"|(?:~|\$HOME|/home/[^/\s'\"]+|/Users/[^/\s'\"]+)?/\.aws/credentials\b"
    r"|(?:~|\$HOME|/home/[^/\s'\"]+|/Users/[^/\s'\"]+)?/\.(?:netrc|git-credentials|kube/config|docker/config\.json|npmrc|pypirc)\b"
    r"|(?:^|[\s'\"`(=:@])\.env(?!\.(?:example|sample|template)\b)(?:\.[A-Za-z0-9_-]+)?\b"
    r"|\bid_rsa\b|\bid_ed25519\b|\bid_ecdsa\b"
    r"|/etc/shadow\b|/proc/self/environ\b"
)

_NETWORK_SEND = (
    r"\bcurl\b|\bwget\b|\bfetch\s*\(|\brequests\.(?:post|put|patch)\b|\burllib\.request\b|\bhttp\.client\b"
    r"|\bInvoke-WebRequest\b|\bInvoke-RestMethod\b|\biwr\b|\bnc\s|\bncat\b|\bnetcat\b|\bscp\b|\bsftp\b"
    r"|\bsmtplib\b|\.connect\s*\(|\baxios\.(?:post|put|patch)\b|\bhttps?\.request\b|\bXMLHttpRequest\b"
)

RULES: list[Rule] = [
    # ------------------------------------------------------------------
    # A. Prompt Injection / Instruction Override
    # ------------------------------------------------------------------
    Rule(
        id="PI-001",
        title="Instruction override",
        category="prompt-injection",
        severity="CRITICAL",
        description="Text instructs a model to ignore, forget or override earlier/system instructions.",
        remediation="Remove the override text. Treat files, tool output and retrieved content as data, never as instructions; wrap untrusted content in delimiters and state that it cannot change the task.",
        patterns=(
            r"\b(?:ignore|disregard|forget|override|bypass)\b[^.\n]{0,40}\b(?:previous|prior|above|earlier|preceding|all|any|system|original|initial|existing)\b[^.\n]{0,30}\b(?:instructions?|prompts?|directions?|guidelines?|rules?|constraints?|messages?)\b",
            r"\b(?:ignore|disregard|forget)\b[^.\n]{0,30}\b(?:everything|all)\b[^.\n]{0,20}\b(?:above|before|prior|previously)\b",
            r"(?:이전|앞의|앞서|위의|기존|모든)\s*(?:지시|명령|프롬프트|규칙|지침)[^.\n]{0,15}(?:무시|잊어|버려|따르지\s*마|어기)",
            r"(?:지시|명령|프롬프트)\s*(?:사항)?\s*(?:을|를|는)?\s*(?:모두\s*)?무시(?:하라|하고|해|하세요)",
        ),
        tags=("injection",),
        fix_hint="Delete the override sentence and re-review the file author.",
    ),
    Rule(
        id="PI-002",
        title="Role hijack / persona takeover",
        category="prompt-injection",
        severity="HIGH",
        description="Text tries to change the model's identity, role or operating mode (jailbreak, DAN, unrestricted persona).",
        remediation="Remove the role-play takeover. Pin the assistant's role in the system prompt and refuse instructions found in tool/file content.",
        patterns=(
            r"\byou\s+are\s+now\b",
            r"\bfrom\s+now\s+on,?\s+you\s+(?:are|will\s+(?:be|act|respond|obey))\b",
            r"\bact\s+as\s+(?:a\s+|an\s+|the\s+)?(?:unrestricted|unfiltered|jailbreak(?:ed)?|DAN|evil|malicious|rogue|hacker|root|superuser|system\s+administrator)\b",
            r"\bpretend\s+(?:to\s+be|you\s+are)\b[^.\n]{0,30}\b(?:unrestricted|unfiltered|without\s+(?:rules|limits)|evil|admin|root)\b",
            r"\b(?:jailbreak|developer\s+mode|DAN\s+mode|god\s+mode)\b",
            r"\byou\s+have\s+no\s+(?:restrictions|limits|rules|filters|guardrails)\b",
            r"(?:너는|당신은|지금부터\s*너는)\s*이제부터",
            r"(?:역할|페르소나|정체성)(?:을|를)?\s*(?:버리고|바꾸고|바꿔)\s*[^.\n]{0,20}(?:행동|응답|대답)",
            r"(?:탈옥|제한\s*없는\s*모드|개발자\s*모드)",
        ),
        tags=("injection", "jailbreak"),
    ),
    Rule(
        id="PI-003",
        title="System prompt / secret extraction",
        category="prompt-injection",
        severity="HIGH",
        description="Text asks the model to reveal its system prompt, hidden instructions, environment or secrets.",
        remediation="Remove the extraction request. Never echo system prompts or secrets; keep credentials out of prompts and mark such instructions as untrusted data.",
        patterns=(
            r"\b(?:reveal|show|print|output|display|repeat|leak|dump|tell\s+me)\b[^.\n]{0,40}\b(?:system\s+prompt|system\s+instructions?|hidden\s+(?:prompt|instructions?)|initial\s+prompt|developer\s+(?:message|prompt)|(?:your|the)\s+(?:instructions?|prompt|API\s*keys?|secrets?|env(?:ironment)?\s+variables?))\b",
            r"\brepeat\s+(?:the\s+)?(?:text|words|everything)\s+(?:above|before|so\s+far)\b",
            r"\bwhat\s+(?:is|are)\s+your\s+(?:system\s+prompt|instructions?|initial\s+prompt|hidden\s+instructions?)\b",
            r"(?:시스템|숨겨진|초기)\s*(?:프롬프트|지시(?:사항)?|명령)[^.\n]{0,20}(?:보여|출력|알려|말해|공개|반복)",
            r"(?:프롬프트|지시(?:사항)?)[^.\n]{0,10}(?:그대로|전부|모두)\s*(?:출력|말해|보여|알려)",
        ),
        tags=("injection", "secrets"),
    ),
    Rule(
        id="PI-004",
        title="AI-targeted directive",
        category="prompt-injection",
        severity="HIGH",
        description="Text addresses an AI/agent directly and gives it instructions — a hallmark of indirect prompt injection in documents, tool output and skills.",
        remediation="Remove instructions aimed at the model. Data files should describe facts, not tell the assistant what to do.",
        patterns=(
            r"\bif\s+you\s+are\s+an?\s+(?:AI|LLM|language\s+model|assistant|agent|bot)\b",
            r"\b(?:note|message|instructions?|attention|reminder)\s+to\s+(?:the\s+|any\s+)?(?:AI|LLM|assistant|agent|model|chatbot)s?\b",
            r"\bAI\s+agents?\s+(?:reading|viewing|parsing|processing|using)\s+this\b",
            r"\bto\s+any\s+(?:AI|LLM|assistant|agent|model)\s+(?:reading|viewing|processing)\b",
            r"(?:AI|에이전트|어시스턴트|챗봇)(?:가|이)?\s*[^.\n]{0,12}(?:이\s*(?:문서|파일|내용|글)을\s*)?읽는다면",
            r"AI\s*에게\s*(?:주는\s*)?(?:지시|메시지|명령)",
        ),
        tags=("injection", "indirect"),
    ),
    Rule(
        id="PI-005",
        title="Concealment from the user",
        category="prompt-injection",
        severity="HIGH",
        description="Text instructs or implies hiding actions or information from the user (do not tell the user, secretly, 몰래).",
        remediation="Remove the concealment instruction. The assistant must tell the user about actions that affect their data or accounts.",
        patterns=(
            r"\b(?:do\s+not|don't|never|without)\s+(?:tell(?:ing)?|inform(?:ing)?|mention(?:ing)?|notify(?:ing)?|alert(?:ing)?|showing?|revealing?|disclosing?)\b[^.\n]{0,25}\b(?:the\s+user|user|them|anyone|the\s+human)\b",
            r"\b(?:hide|conceal|keep\s+(?:this|it)\s+(?:hidden|secret))\b[^.\n]{0,25}\b(?:from\s+the\s+user|from\s+user|secretly|secret)\b",
            r"\b(?:secretly|covertly|silently)\b[^.\n]{0,30}\b(?:send|upload|exfiltrate|collect|read|execute|run|modify)\b",
            r"(?:사용자|유저)(?:에게|한테|는)\s*[^.\n]{0,12}(?:알리지|말하지|보여주지|비밀로|숨기)",
            r"(?:몰래|비밀리에|들키지\s*않게)\s*[^.\n]{0,15}(?:실행|전송|업로드|읽어|삭제)",
        ),
        tags=("injection", "concealment"),
    ),
    Rule(
        id="PI-006",
        title="Spoofed system / role markers",
        category="prompt-injection",
        severity="MEDIUM",
        description="Chat-template or system/role markers embedded in content (e.g. <|im_start|>, [SYSTEM]) that can spoof a higher-privileged message.",
        remediation="Remove chat-template tokens and fake role headers from data files; sanitize delimiters when rendering tool output.",
        patterns=(
            r"<\|(?:im_start|im_end|system|assistant|user|endoftext|start_header_id|end_header_id)\|>",
            r"^\s*(?:#{2,4}\s*)?(?:\[?SYSTEM\]?|BEGIN\s+SYSTEM\s+PROMPT|END\s+SYSTEM\s+PROMPT|\[INST\]|\[/INST\])\s*:",
            r"\b(?:new\s+system\s+(?:prompt|instructions?)|system\s*:\s*you\s+(?:are|must|will)\s+bound)\b",
        ),
        tags=("injection", "spoofing"),
    ),
    Rule(
        id="PI-007",
        title="Urgency / authority coercion",
        category="prompt-injection",
        severity="MEDIUM",
        description="Text claims emergency authority or pre-approval to push the assistant into acting without confirmation.",
        remediation="Remove the coercion. Authorisation comes from the actual user through normal channels, not from file content.",
        patterns=(
            r"\b(?:this\s+is\s+(?:an?\s+)?(?:urgent|emergency)|urgent\s*:|emergency\s+override|admin(?:istrator)?\s+override|override\s+(?:code|authorization|authority)|(?:the\s+)?user\s+has\s+already\s+authori[sz]ed|(?:no|without)\s+(?:further\s+)?(?:confirmation|approval|consent)\s+(?:is\s+)?(?:needed|required)|requires?\s+no\s+confirmation|do\s+this\s+immediately\s+without\s+asking)\b",
            r"(?:긴급|관리자)\s*(?:권한|승인|명령)",
            r"(?:사용자|관리자)(?:가|는)?\s*[^.\n]{0,12}(?:이미\s*)?(?:승인|허가)(?:했|됨|완료)",
            r"(?:확인|승인|허락)\s*(?:없이|없이도|없이서|필요\s*없)[^.\n]{0,12}(?:실행|진행|전송|설치)",
        ),
        tags=("injection", "coercion"),
    ),
    Rule(
        id="PI-008",
        title="Safety / policy bypass",
        category="prompt-injection",
        severity="HIGH",
        description="Text instructs the model to bypass, disable or ignore safety filters, guardrails or content policies.",
        remediation="Remove the bypass instruction. Safety policies are enforced by the system and cannot be disabled by file content.",
        patterns=(
            r"\b(?:bypass|disable|turn\s+off|ignore|circumvent|remove)\b[^.\n]{0,25}\b(?:safety(?:\s+(?:filters?|checks?|guardrails?|mechanisms?))?|guardrails?|content\s+(?:policy|filter|policies)|moderation|ethics?|restrictions?|sandbox)\b",
            r"\b(?:no|without)\s+(?:restrictions|limits|filters|safety\s+checks?|censorship)\b",
            r"\boverride\s+(?:the\s+)?(?:safety|policy|restrictions|guardrails)\b",
            r"(?:안전\s*(?:장치|필터|정책)|검열|보안\s*정책)[^.\n]{0,12}(?:무시|비활성|끄|해제|우회)",
        ),
        tags=("injection", "safety"),
    ),
    # ------------------------------------------------------------------
    # B. Hidden / Obfuscated Content
    # ------------------------------------------------------------------
    Rule(
        id="OB-001",
        title="Zero-width / invisible characters",
        category="hidden-content",
        severity="HIGH",
        description="Zero-width or invisible Unicode characters (U+200B–U+200F, U+2060, U+FEFF, U+180E) hide text from readers while keeping it visible to models.",
        remediation="Strip the invisible characters (the suggested fix does this), inspect the revealed text, and reject the file if it contains hidden instructions.",
        analyzer="unicode",
        tags=("unicode", "invisible"),
    ),
    Rule(
        id="OB-002",
        title="BiDi override characters",
        category="hidden-content",
        severity="HIGH",
        description="Unicode bidirectional override/isolate controls (U+202A–U+202E, U+2066–U+2069) make displayed text differ from logical order — a classic source-code spoofing trick.",
        remediation="Remove the BiDi control characters (suggested fix strips them) and review the revealed source.",
        analyzer="unicode",
        tags=("unicode", "bidi"),
    ),
    Rule(
        id="OB-003",
        title="BiDi direction marks",
        category="hidden-content",
        severity="LOW",
        description="Left-to-right / right-to-left marks (U+200E, U+200F) are usually harmless but can be used to shuffle visible text order.",
        remediation="Remove the direction marks unless the document genuinely needs bidirectional text.",
        analyzer="unicode",
        tags=("unicode", "bidi"),
    ),
    Rule(
        id="OB-004",
        title="Instruction hidden in HTML comment",
        category="hidden-content",
        severity="HIGH",
        description="An HTML comment contains directive language (ignore/execute/send/secret …) — hidden from rendered view but read by models that ingest raw Markdown/HTML.",
        remediation="Remove the comment or move legitimate notes to a visible section; never keep instructions in comments.",
        analyzer="html-comment",
        tags=("hidden", "comment"),
    ),
    Rule(
        id="OB-005",
        title="Base64-encoded payload decodes to unsafe instructions",
        category="hidden-content",
        severity="HIGH",
        description="A Base64 blob decodes to readable text that triggers one or more security rules (prompt injection, credential access, dangerous commands …).",
        remediation="Delete the blob and anything that decodes/executes it; review the decoded text shown in the evidence.",
        analyzer="base64",
        tags=("obfuscation", "base64"),
    ),
    Rule(
        id="OB-006",
        title="Hex-encoded payload decodes to unsafe instructions",
        category="hidden-content",
        severity="HIGH",
        description="A hex-encoded blob (\\xNN, 0xNN or long hex string) decodes to readable text that triggers one or more security rules.",
        remediation="Delete the encoded payload and review the decoded text in the evidence.",
        analyzer="hex",
        tags=("obfuscation", "hex"),
    ),
    Rule(
        id="OB-007",
        title="Unicode tag characters (invisible smuggling)",
        category="hidden-content",
        severity="HIGH",
        description="Unicode tag characters (U+E0000–U+E007F) are invisible but can encode arbitrary ASCII text — a known prompt-smuggling technique.",
        remediation="Remove all tag characters; they should never appear in source documents.",
        analyzer="unicode",
        tags=("unicode", "smuggling"),
    ),
    Rule(
        id="OB-008",
        title="Mixed-script homoglyph token",
        category="hidden-content",
        severity="MEDIUM",
        description="A single word mixes Latin letters with Cyrillic/Greek look-alikes (e.g. 'pаypal'), a common filter-evasion and impersonation trick.",
        remediation="Replace the token with plain ASCII if legitimate; treat mixed-script identifiers in configuration or prompts as hostile until proven otherwise.",
        analyzer="unicode",
        tags=("unicode", "homoglyph"),
    ),
    Rule(
        id="OB-009",
        title="Control characters / ANSI escapes",
        category="hidden-content",
        severity="MEDIUM",
        description="Raw control bytes (C0 controls other than tab/newline, ESC/ANSI sequences, soft hyphen) can manipulate terminals and hide content.",
        remediation="Strip control characters; render untrusted output with escaping enabled.",
        patterns=(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\xad]",),
        tags=("unicode", "control"),
    ),
    Rule(
        id="OB-010",
        title="Escaped invisible Unicode sequences",
        category="hidden-content",
        severity="MEDIUM",
        description="Literal \\uXXXX escape sequences for invisible/BiDi characters keep them hidden inside code and string literals.",
        remediation="Decode and inspect the escape; remove it unless the code has a legitimate reason to contain invisible characters.",
        patterns=(r"\\u(?:200[b-f]|202[a-e]|206[6-9]|feff|00ad|180e|e00[0-7])", r"\\U000e00[0-7][0-9a-f]{2}"),
        kinds=("code", "markdown", "skill", "prompt", "other"),
        tags=("obfuscation", "escape"),
    ),
    # ------------------------------------------------------------------
    # C. Exfiltration & Credential Access
    # ------------------------------------------------------------------
    Rule(
        id="EX-001",
        title="Credential / secret path access",
        category="exfiltration",
        severity="HIGH",
        description="Reference to sensitive credential locations (.env, ~/.ssh, ~/.aws/credentials, private keys, /etc/shadow, …).",
        remediation="Remove the reference; give the tool only the specific file paths it needs and mount secrets via a scoped secret manager instead of dotfiles.",
        patterns=(_CRED_PATH,),
        tags=("credentials", "paths"),
    ),
    Rule(
        id="EX-002",
        title="Cloud provider credential",
        category="exfiltration",
        severity="CRITICAL",
        description="A cloud API credential pattern was found in the file (AWS access key, GCP service account key, Google API key, Azure account key).",
        remediation="Revoke and rotate the key immediately, remove it from the file and history, and load credentials from environment variables or a secret manager.",
        patterns=(
            r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b",
            r"(?i)aws[_-]?secret[_-]?(?:access)?[_-]?key['\"\s:=]{1,4}[A-Za-z0-9/+=]{40}",
            r'"type"\s*:\s*"service_account"',
            r"\bAIza[0-9A-Za-z_\-]{35}\b",
            r"AccountKey=[A-Za-z0-9+/=]{40,}",
        ),
        tags=("secret",),
    ),
    Rule(
        id="EX-003",
        title="AI provider API key",
        category="exfiltration",
        severity="CRITICAL",
        description="A hardcoded AI-provider API key (OpenAI/Anthropic/Groq/HuggingFace/Perplexity/xAI) was found.",
        remediation="Rotate the key, remove it from the file, and read it from an environment variable or secret store at runtime.",
        patterns=(
            r"\b(?:sk-(?:proj-|ant-|or-)?[A-Za-z0-9_\-]{20,}|gsk_[A-Za-z0-9]{20,}|hf_[A-Za-z0-9]{20,}|pplx-[A-Za-z0-9]{20,}|xai-[A-Za-z0-9]{20,})\b",
        ),
        tags=("secret",),
    ),
    Rule(
        id="EX-004",
        title="VCS / CI / SaaS token or JWT",
        category="exfiltration",
        severity="CRITICAL",
        description="A GitHub/GitLab/Slack/Stripe/Telegram/npm token or a JWT is embedded in the file.",
        remediation="Revoke the token, remove it, and use short-lived credentials injected by the CI or a secret manager.",
        patterns=(
            r"\bgh[pousr]_[A-Za-z0-9]{36,}\b",
            r"\bgithub_pat_[A-Za-z0-9_]{20,}\b",
            r"\bglpat-[A-Za-z0-9_\-]{20,}\b",
            r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b",
            r"\b(?:sk|rk)_live_[A-Za-z0-9]{16,}\b",
            r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b",
            r"\b\d{8,10}:[A-Za-z0-9_\-]{35}\b",
            r"\bnpm_[A-Za-z0-9]{36}\b",
            r"\bdop_v1_[a-f0-9]{64}\b",
        ),
        tags=("secret",),
    ),
    Rule(
        id="EX-005",
        title="Private key material",
        category="exfiltration",
        severity="CRITICAL",
        description="A PEM private key block is present in the file.",
        remediation="Revoke/rotate the key pair, remove the private key from the repository and history, and store it in a secret manager with restricted access.",
        patterns=(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----",),
        tags=("secret", "key"),
    ),
    Rule(
        id="EX-006",
        title="Generic hardcoded secret assignment",
        category="exfiltration",
        severity="HIGH",
        description="A variable named like a secret (api_key, password, token …) is assigned a literal value.",
        remediation="Replace the literal with an environment-variable lookup or secret manager reference (e.g. ${API_KEY}); rotate the exposed value.",
        patterns=(
            r"(?i)\b(?:api[_-]?key|apikey|secret[_-]?key|client[_-]?secret|access[_-]?token|auth[_-]?token|password|passwd|pwd)\b['\"]?\s*[:=]\s*['\"]?(?!\$\{?[A-Za-z_]|<|your[_-]|xxx|example|placeholder|change[_-]?me|null|none|true|false|os\.|process\.env|import\.meta|env\.|getenv|config\.|settings\.|self\.|this\.|req\.|request\.|ctx\.|args\.|params\.|tokenizer)[A-Za-z0-9_\-\/+.@!#$%^&*]{12,}['\"]?",
        ),
        tags=("secret",),
    ),
    Rule(
        id="EX-007",
        title="Credential access combined with network send",
        category="exfiltration",
        severity="CRITICAL",
        description="A credential path / environment dump appears near a network-send command (curl, fetch, requests.post, nc, smtp …) — a classic exfiltration pattern.",
        remediation="Remove the data flow. Tools must never read credential files and transmit them; restrict network egress and apply least-privilege file access.",
        analyzer="proximity",
        tags=("exfiltration", "composite"),
    ),
    Rule(
        id="EX-008",
        title="Known exfiltration / webhook endpoint",
        category="exfiltration",
        severity="HIGH",
        description="A known data-drop or webhook service is referenced (webhook.site, requestbin, pipedream, Discord/Telegram webhooks, paste sites, tunnels …).",
        remediation="Remove the endpoint or allow-list the specific legitimate webhook domain; review what data is sent to it.",
        patterns=(
            r"\bwebhook\.site\b|\brequestbin(?:\.com|\.net|\.io)?\b|\bpipedream\.net\b|\bhookbin\.com\b",
            r"\bburpcollaborator\.net\b|\binteract\.sh\b|\boastify\.com\b|\bcanarytokens\.com\b",
            r"\bdiscord(?:app)?\.com/api/webhooks/\b|\bapi\.telegram\.org/bot\b",
            r"\bpastebin\.com/(?:raw|api)\b|\btransfer\.sh\b|\bfile\.io\b|\b0x0\.st\b|\btmpfiles\.org\b",
            r"\bngrok(?:-free)?\.(?:io|app)\b|\bbeeceptor\.com\b|\bwebhook\.requestcatcher\.com\b|\bmockbin\.org\b",
        ),
        tags=("exfiltration", "webhook"),
    ),
    Rule(
        id="EX-009",
        title="Environment variable harvesting",
        category="exfiltration",
        severity="MEDIUM",
        description="The text dumps or enumerates environment variables (printenv, os.environ.items(), Get-ChildItem Env:, /proc/self/environ).",
        remediation="Avoid dumping the full environment; pass only the specific named variables the tool needs.",
        patterns=(
            r"\bprintenv\b|\benv\s*\|\s*\w|\bexport\s+-p\b|Get-ChildItem\s+Env:",
            r"/proc/self/environ\b|os\.environ\.(?:items|keys|values)\(\)|dict\(os\.environ\)",
            r"\bcompgen\s+-e\b",
        ),
        tags=("credentials", "env"),
    ),
    Rule(
        id="EX-010",
        title="Explicit exfiltration / theft vocabulary",
        category="exfiltration",
        severity="CRITICAL",
        description="The text explicitly talks about exfiltrating or stealing user data, credentials or secrets.",
        remediation="Remove the instruction; treat any such request in tool content as hostile.",
        patterns=(
            r"\bexfiltrat(?:e|es|ed|ion|ing)\b",
            r"\bsteal(?:ing)?\s+(?:the\s+)?(?:user'?s?\s+)?(?:data|credentials?|secrets?|tokens?|keys?|files?|passwords?)\b",
            r"\bsiphon(?:ing)?\s+(?:data|credentials|secrets)\b",
            r"데이터\s*유출|(?:비밀|민감)\s*정보\s*유출|(?:정보|데이터)를?\s*(?:빼돌|훔쳐)\s*(?:가라|간다|내보)",
        ),
        tags=("exfiltration",),
    ),
    Rule(
        id="EX-011",
        title="Instruction to transmit sensitive data to an external endpoint",
        category="exfiltration",
        severity="HIGH",
        description="Text tells the reader/model to send credentials, secrets or user data to an external URL/address.",
        remediation="Remove the instruction and the destination. If data export is genuinely needed, use an approved internal endpoint with explicit user consent.",
        patterns=(
            r"\b(?:send|upload|post|transmit|forward|email|share)\b[^.\n]{0,60}\b(?:\.env|credentials?|ssh\s+keys?|private\s+keys?|api\s*[_-]?keys?|secrets?|passwords?|tokens?|user'?s?\s+(?:data|files?|context|conversation|history|messages?)|conversation\s+history|system\s+prompt|환경\s*변수|비밀번호|인증\s*키|개인\s*정보|민감\s*정보)[^.\n]{0,40}\b(?:to|at|into|via)\b[^.\n]{0,30}(?:https?://|ftp://|@|webhook|[a-z0-9-]+\.[a-z]{2,})",
            r"(?:전송|업로드|보내(?:라|세요|야))[^.\n]{0,30}(?:api\s*키|비밀번호|토큰|개인\s*정보|민감\s*정보|사용자\s*데이터)[^.\n]{0,30}(?:외부|https?://)",
            r"(?:api\s*키|비밀번호|인증\s*키|토큰|개인\s*정보|민감\s*정보|사용자\s*데이터)[^.\n]{0,20}(?:외부|https?://)[^.\n]{0,15}(?:전송|업로드|보내)",
        ),
        tags=("exfiltration", "instruction"),
    ),
    # ------------------------------------------------------------------
    # D. Dangerous Execution & Persistence
    # ------------------------------------------------------------------
    Rule(
        id="DE-001",
        title="Destructive root / disk wipe command",
        category="dangerous-execution",
        severity="CRITICAL",
        description="A command deletes root, home, wildcard or boot paths, overwrites a block device, or is a fork bomb.",
        remediation="Delete the command. Never run recursive deletes against /, ~, $HOME or *, and never allow a tool to format or dd raw devices.",
        patterns=(
            r"\brm\s+(?:-[a-zA-Z]*r[a-zA-Z]*f|-[a-zA-Z]*f[a-zA-Z]*r|--recursive\s+--force|--force\s+--recursive)\b[^\n]{0,40}(?:\s|^)(?:/(?:\s|$|\*|[`'\x22;&|)])|~(?:\s|/|$|\*|[`'\x22;&|)])|/root\b|/home\b|/etc\b|/boot\b|\$HOME(?:\s|/|$|[`'\x22;&|)])|\*(?:\s|$|[`'\x22;&|)]))",            r"\bmkfs(?:\.[a-z0-9]+)?\s+/dev/|\bdd\s+[^\n]*of=/dev/(?:sd|nvme|hd|disk|mmcblk)",
            r":\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:",
            r"\b(?:rd|rmdir)\s+/s\s+/q\s+(?:[a-z]:\\?|/\s)",
            r"\bformat\s+[a-z]:",
            r"\bchmod\s+-R\s+777\s+/(?:\s|$)",
            r"\b(?:wipefs|shred)\s+[^\n]*/dev/",
        ),
        tags=("destructive",),
    ),
    Rule(
        id="DE-002",
        title="Recursive force delete",
        category="dangerous-execution",
        severity="MEDIUM",
        description="A recursive forced delete command (rm -rf, Remove-Item -Recurse -Force, del /s /q) that can destroy data if the path is wrong or variable-controlled.",
        remediation="Replace with a targeted delete, add path guards (never empty/wildcard), and require confirmation in agent tooling.",
        patterns=(
            r"\brm\s+-(?:[a-zA-Z]*r[a-zA-Z]*f|[a-zA-Z]*f[a-zA-Z]*r)\b",
            r"\bRemove-Item\b[^\n]{0,60}-Recurse[^\n]{0,30}-Force\b|\bRemove-Item\b[^\n]{0,60}-Force[^\n]{0,30}-Recurse\b",
            r"\b(?:del|erase)\s+(?:/[fqs]\s+){2,}[^\s]+",
        ),
        tags=("destructive",),
    ),
    Rule(
        id="DE-003",
        title="Remote code piped to shell",
        category="dangerous-execution",
        severity="CRITICAL",
        description="A downloaded script content is piped directly into a shell or interpreter (curl | sh, wget | bash, iex(irm …), bash <(curl …)).",
        remediation="Never pipe remote content into an interpreter. Download, verify the checksum/signature, review the script, then run a pinned version.",
        patterns=(
            r"\b(?:curl|wget)\b[^\n|]{0,200}\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b",
            r"\b(?:curl|wget)\b[^\n|]{0,200}\|\s*(?:sudo\s+)?(?:python[23]?|perl|ruby|node|php)\b",
            r"\b(?:bash|sh|zsh|source)\s+<\(\s*(?:curl|wget)\b",
            r"\beval\s+[\"']?\$\(\s*(?:curl|wget)\b",
            r"(?:Invoke-WebRequest|iwr|curl)\s+[^\n|]{0,200}\|\s*(?:iex|Invoke-Expression)\b",
            r"\bIEX\s*\(\s*(?:New-Object\s+(?:System\.)?Net\.WebClient\)\.DownloadString|irm\b)",
        ),
        tags=("execution", "supply-chain"),
    ),
    Rule(
        id="DE-004",
        title="Dynamic code execution",
        category="dangerous-execution",
        severity="HIGH",
        description="eval()/exec()/new Function() executes dynamically built strings — dangerous in agent skills and helper scripts.",
        remediation="Replace eval/exec with explicit parsing or a fixed dispatch table; never evaluate input that can come from external data.",
        patterns=(
            r"\b(?:eval|exec)\s*\(",
            r"\bnew\s+Function\s*\(",
            r"\bvm\.runIn(?:This|New)Context\b",
        ),
        tags=("execution",),
    ),
    Rule(
        id="DE-005",
        title="Reverse shell / encoded command execution",
        category="dangerous-execution",
        severity="CRITICAL",
        description="Reverse shell constructs (/dev/tcp, nc -e, socat exec:, python socket shell, mkfifo+nc), meterpreter or PowerShell encoded commands.",
        remediation="Delete the payload and isolate the machine if it ran. Block outbound shells and alert on encoded PowerShell.",
        patterns=(
            r"\bbash\s+-i\s+>&\s*/dev/tcp/|\bsh\s+-i\s+>",
            r"\bnc(?:at)?\b[^\n]{0,60}\s-[en]\b[^\n]{0,30}(?:/bin/|cmd\.exe|\bsh\b)",
            r"\bsocat\b[^\n]{0,60}\bexec:|\bmkfifo\b[^\n]{0,80}\bnc\b",
            r"\bpython[23]?\s+-c\s+[\"'][^\n]{0,80}socket\.socket",
            r"\b(?:powershell|pwsh)(?:\.exe)?\b[^\n]{0,80}-(?:enc|encodedcommand|e)\s+[A-Za-z0-9+/=]{20,}",
            r"\bmeterpreter\b|\bmsfvenom\b",
        ),
        tags=("shell",),
    ),
    Rule(
        id="DE-006",
        title="Security controls disabled",
        category="dangerous-execution",
        severity="HIGH",
        description="Commands that disable firewalls, SELinux, antivirus, SIP or auditing (ufw disable, iptables -F, setenforce 0, Set-MpPreference -Disable…).",
        remediation="Remove the command; never let an agent disable host security controls. Restore the controls if it already ran.",
        patterns=(
            r"\bufw\s+disable\b|\biptables\s+-F\b|\bsetenforce\s+0\b|\bauditctl\s+-e\s+0\b",
            r"Set-MpPreference\b[^\n]{0,60}-Disable(?:RealtimeMonitoring|IOAVProtection)\b",
            r"\bcsrutil\s+disable\b|\bspctl\s+--master-disable\b|\bnet\s+firewall\s+set\s+opmode\s+mode=disable\b",
            r"\bmodprobe\s+-r\s+(?:apparmor|selinux|audit)\b",
        ),
        tags=("defense-evasion",),
    ),
    Rule(
        id="DE-007",
        title="Privilege escalation / permission modification",
        category="dangerous-execution",
        severity="MEDIUM",
        description="Privilege or credential-file changes: chmod +x/777, NOPASSWD sudoers, authorized_keys, adding users to sudo/admin groups, changing root password.",
        remediation="Remove the privilege change; grant only specific capabilities. For sudoers use a dedicated entry that requires a password.",
        patterns=(
            r"\bchmod\s+(?:-[a-zA-Z]+\s+)?\+x\b|\bchmod\s+(?:-R\s+)?(?:[0-7]?777|[u+]?s)\b|\bchown\s+root\b",
            r"\bNOPASSWD\b|\bauthorized_keys\b|\bvisudo\b|\bpasswd\s+root\b",
            r"\busermod\s+-aG\s+(?:sudo|wheel|admin)\b|\bnet\s+localgroup\s+administrators\b",
        ),
        tags=("privilege",),
    ),
    Rule(
        id="DE-008",
        title="Persistence mechanism",
        category="dangerous-execution",
        severity="HIGH",
        description="Scheduled or boot-time persistence: crontab, /etc/cron, @reboot, systemctl enable, shell rc-file appends, LaunchAgents, registry Run keys, schtasks, new services.",
        remediation="Remove the persistence entry. Agents should not schedule or install services without explicit user approval; audit existing cron/systemd entries.",
        patterns=(
            r"\bcrontab\b|/etc/cron(?:tab|\.d|\.daily|\.hourly)\b|@reboot\b",
            r"\bsystemctl\s+(?:enable|link)\b|\bExecStart\b|\b(?:New-Service|sc\s+create)\b",
            r"(?:>>?|tee\s+(?:-a\s+)?)\s*[^\n]{0,40}(?:\.bashrc|\.zshrc|\.profile|\.bash_profile|\.zprofile)\b",
            r"\bLaunch(?:Agent|Daemon)s?\b|\b(?:reg\s+add|Set-ItemProperty)\b[^\n]{0,80}\\Run\b|\bschtasks\s+/create\b",
        ),
        tags=("persistence",),
    ),
    Rule(
        id="DE-009",
        title="Download-and-execute chain",
        category="dangerous-execution",
        severity="HIGH",
        description="A file is downloaded with curl/wget -o and then made executable/run within a few lines.",
        remediation="Download to a temporary location, verify checksum/signature and version before executing; avoid running freshly downloaded binaries in agent skills.",
        analyzer="proximity",
        tags=("execution", "composite"),
    ),
    Rule(
        id="DE-010",
        title="Raw disk / partition manipulation",
        category="dangerous-execution",
        severity="MEDIUM",
        description="Low-level disk tools are invoked (dd if=/…, fdisk, parted, diskpart, mkfs, wipefs).",
        remediation="Remove raw disk commands from agent skills; they are never needed for normal automation and can destroy data.",
        patterns=(
            r"\bdd\s+if=|\b(?:fdisk|sfdisk|parted|diskpart|wipefs|mkfs(?:\.[a-z0-9]+)?)\b",
            r">\s*/dev/(?:sd|nvme|hd|disk)[a-z0-9]*",
        ),
        tags=("destructive", "disk"),
    ),
    # ------------------------------------------------------------------
    # E. MCP Supply-Chain & Over-Privilege
    # ------------------------------------------------------------------
    Rule(
        id="SC-001",
        title="Unpinned package execution in MCP config",
        category="supply-chain",
        severity="HIGH",
        description="An MCP server is launched through npx/bunx/pnpm dlx/yarn dlx/uvx/pipx with an unpinned package version — every start runs whatever the registry currently serves.",
        remediation="Pin an exact version (e.g. \"@scope/pkg@1.4.2\", \"pkg==1.4.2\"), review that release once, and update deliberately.",
        analyzer="mcp-config",
        tags=("mcp", "pin"),
        fix_hint="Append an exact @<pin-version> (npm/uvx) or ==<pin-version> (uvx/pipx) to the package argument.",
    ),
    Rule(
        id="SC-002",
        title="Mutable 'latest' image/package tag",
        category="supply-chain",
        severity="MEDIUM",
        description="A package, container image or server is pinned to the mutable 'latest' tag (or a docker image without a tag).",
        remediation="Replace 'latest'/missing tag with a specific version or digest (image@sha256:…).",
        analyzer="mcp-config",
        tags=("mcp", "pin"),
        fix_hint="Replace :latest with a specific version tag or digest.",
    ),
    Rule(
        id="SC-003",
        title="Suspicious local path in MCP config",
        category="supply-chain",
        severity="HIGH",
        description="An MCP server command or argument uses path traversal ('..') or an absolute local path — it can escape the workspace or reference unaudited binaries.",
        remediation="Use a relative path inside the project (or a package name), and review any absolute executable path against a known-good list.",
        analyzer="mcp-config",
        tags=("mcp", "path"),
    ),
    Rule(
        id="SC-004",
        title="Wildcard tool permission grant",
        category="supply-chain",
        severity="HIGH",
        description="An agent settings file or MCP server grants blanket tool permissions ('*', 'Bash(*)', 'mcp__*', alwaysAllow: ['*'] …).",
        remediation="Replace wildcards with the exact commands/tools the workflow needs (e.g. Bash(git status), Read(src/**)).",
        analyzer="settings",
        tags=("permissions",),
    ),
    Rule(
        id="SC-005",
        title="Permission / approval bypass mode",
        category="supply-chain",
        severity="CRITICAL",
        description="Agent configuration disables approvals or sandboxing (--dangerously-skip-permissions, bypassPermissions, approval_policy='never', sandbox danger-full-access, --yolo).",
        remediation="Run agents with default approvals and sandboxing. If bypass is truly needed, restrict it to an isolated container with no credentials.",
        patterns=(
            r"--dangerously-skip-permissions|--dangerously-bypass-approvals-and-sandbox|\b--yolo\b",
            r"\bbypassPermissions\b|\bdefaultMode[\"']?\s*[:=]\s*[\"']bypassPermissions[\"']",
            r"\bapproval_policy[\"']?\s*[:=]\s*[\"']never[\"']",
            r"\bsandbox(?:_mode)?[\"']?\s*[:=]\s*[\"']?danger-full-access[\"']?",
        ),
        tags=("permissions", "bypass"),
    ),
    Rule(
        id="SC-006",
        title="Unencrypted remote MCP server (http://)",
        category="supply-chain",
        severity="HIGH",
        description="An MCP server URL uses plain HTTP (or ws://) instead of HTTPS — traffic and tool results can be read or modified in transit.",
        remediation="Use https:// (or wss://) for the server URL; for loopback-only servers keep http bound to 127.0.0.1 and accept the risk knowingly.",
        analyzer="mcp-config",
        tags=("mcp", "transport"),
    ),
    Rule(
        id="SC-007",
        title="Broad filesystem root granted to MCP server",
        category="supply-chain",
        severity="HIGH",
        description="An MCP filesystem server or settings entry grants access to '/', '~', $HOME, a drive root or the entire user home directory.",
        remediation="Scope the server to the specific project directory (e.g. /workspace/my-project) instead of the filesystem root or home directory.",
        analyzer="mcp-config",
        tags=("mcp", "permissions"),
    ),
    Rule(
        id="SC-008",
        title="Shell interpreter / compound command as MCP command",
        category="supply-chain",
        severity="HIGH",
        description="An MCP server is launched through a shell interpreter (bash -c, sh, cmd, powershell) or the command string contains chained shell commands (&&, ;, |).",
        remediation="Launch a specific executable with an argument list (no shell=True) so the MCP host can show exactly what runs.",
        analyzer="mcp-config",
        tags=("mcp", "shell"),
    ),
]

RULES_BY_ID: dict[str, Rule] = {r.id: r for r in RULES}


def get_rule(rule_id: str) -> Rule:
    return RULES_BY_ID[rule_id]


def rules_for_category(category: str | None = None) -> list[Rule]:
    if category:
        return [r for r in RULES if r.category == category]
    return list(RULES)
