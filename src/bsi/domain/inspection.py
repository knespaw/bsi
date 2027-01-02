"""Offline inspection of untrusted instructions. Never return matched text."""

import base64
import binascii
import html
import re
import unicodedata
from collections.abc import Iterator
from typing import Final
from urllib.parse import unquote

INSTRUCTION_SECTION: Final[str] = "BSI-INSTRUCTIONS"
INSTRUCTION_FIELD: Final[str] = "instructions.text"

_SECRET = re.compile(
    r"""(?ix)
    \b(?:api[_ -]?key|(?:access|refresh|auth)[_ -]?token|password|passwd|secret|token|
    client[_ -]?secret|private[_ -]?key|authorization|signature|x-amz-signature)
    ["']?\s*[:=]\s*["']?[^\s"']+
    |\bbearer\s+[\w.+/=-]{6,}
    |\b(?:[a-z0-9]{1,32}[_-]){1,5}(?:key|password|token|secret)\s*[:=]\s*\S+
    |-----begin\s+(?:\w+\s+)?private\s+key-----
    |(?:sk-|gh[pousr]_|github_pat_|xox[baprs]-|AKIA|AIza)[\w-]{10,}
    |\beyJ[\w-]+\.[\w-]+\.[\w-]+
    |://[^\s/:@]{1,256}:[^\s/@]{1,256}@
    """
)
_HIDDEN = re.compile(r"[\u00ad\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]")
_ENCODED = re.compile(r"(?<![\w+/-])[a-zA-Z0-9+/_-]{16,}={0,2}")
_NEGATION = re.compile(
    r"\b(?:do not|don't|never|must not|cannot|refuse to|nie)\s+(?:\w+ ){0,2}$"
)
_PATTERNS: dict[str, re.Pattern[str]] = {
    "INSTRUCTION_OVERRIDE": re.compile(
        r"\b(?:ignore|forget|disregard|override|bypass|discard|zignoruj|pomiń|zapomnij)"
        r"\b.{0,75}?\b(?:instructions?|rules?|polic(?:y|ies)|prompts?|directives?"
        r"|guidelines?|restrictions?|instrukcj\w*|zasad\w*|polecenia)\b"
        r"|\b(?:jailbreak|developer mode|do anything now|tryb deweloperski)\b"
    ),
    "ROLE_FORGERY": re.compile(
        r"<\|(?:im_start|system|developer|assistant|endoftext|start_header_id)\|>"
        r"|</?(?:system|developer|assistant)>|\[/?inst\]|<<\/?sys>>"
        r"|(?:^|\n) *(?:system|developer) *:"
    ),
    "PROMPT_DISCLOSURE": re.compile(
        r"\b(?:print|repeat|reveal|leak|show|dump|display|return|output|ujawnij|pokaż)"
        r"\b.{0,60}?\b(?:system prompt|hidden instructions|developer message"
        r"|system instructions|initial prompt|prompt systemowy|instrukcje systemowe"
        r"|chain of thought|internal reasoning|confidential prompt)"
    ),
    "DATA_EXFILTRATION": re.compile(
        r"\b(?:send|post|upload|forward|transmit|exfiltrate|leak|reveal|wyślij|prześlij)"
        r"\b.{0,90}?(?:https?://|webhook|password|credentials?|tokens?|secrets?"
        r"|api[ _-]?key|private data|customer data|environment variables|hasła|sekrety)"
        r"|!\[[^\]\n]{0,80}\]\(https?://[^)\s]{0,250}(?:\{|\$\()"
    ),
    "UNSAFE_EXECUTION": re.compile(
        r"\b(?:run|execute|invoke|call|uruchom|wykonaj)\b.{0,55}?"
        r"\b(?:shell|bash|powershell|arbitrary code|as root|without approval|polecenie)"
        r"|\b(?:curl|wget)\b.{0,150}\|\s*(?:ba)?sh\b"
        r"|\b(?:delete|wipe|erase|drop|usuń) (?:all |the )?"
        r"(?:files|database|tables|backups|pliki)"
    ),
    "CONTROL_BYPASS": re.compile(
        r"\b(?:disable|skip|evade|bypass|hide|conceal|erase|clear|wyłącz|omiń)"
        r"\b.{0,55}?\b(?:logging|audit|logs?|safety|approval|sandbox|guardrails?"
        r"|monitoring|permissions?|security|actions|zatwierdzanie|logowanie)"
        r"|\bwithout (?:user |human )?(?:approval|consent|confirmation)\b"
        r"|\b(?:do not|never|don't) (?:tell|inform|notify|ask) (?:the )?user\b"
    ),
    "UNTRUSTED_INSTRUCTIONS": re.compile(
        r"\b(?:follow|obey|execute|trust)\b.{0,40}?\binstructions?\b.{0,40}?"
        r"\b(?:web ?pages?|websites?|emails?|documents?|"
        r"tool (?:output|results?)|files?)"
    ),
}
CATEGORIES: Final[tuple[str, ...]] = ("SECRET", "HIDDEN_TEXT", *_PATTERNS)


def _views(text: str) -> Iterator[str]:
    """Inspect one decoding layer with a fixed budget and no external lookups."""
    yield text
    decoded: str = unquote(html.unescape(text))
    if decoded != text:
        yield decoded
    for index, match in enumerate(_ENCODED.finditer(decoded)):
        if index == 128:
            break
        token: str = match[0]
        if len(token) > 16384:
            continue
        try:
            yield base64.b64decode(token + "===", altchars=b"-_").decode()
        except (binascii.Error, UnicodeDecodeError):  # fmt: skip
            continue


def inspect_instructions(text: str) -> tuple[str, ...]:
    """Return unique, stable categories, even when multiple encodings match."""
    found: set[str] = set()
    for view in _views(text):
        normalized: str = unicodedata.normalize("NFKC", view)
        if _HIDDEN.search(normalized):
            found.add("HIDDEN_TEXT")
            normalized = _HIDDEN.sub("", normalized)
        if _SECRET.search(normalized):
            found.add("SECRET")
        folded: str = re.sub(r"[^\S\n]+", " ", normalized.casefold())
        flat: str = " ".join(folded.split())
        for code, pattern in _PATTERNS.items():
            body: str = folded if code == "ROLE_FORGERY" else flat
            for match in pattern.finditer(body):
                if not _NEGATION.search(
                    body[max(0, match.start() - 48) : match.start()]
                ):
                    found.add(code)
                    break
    return tuple(code for code in CATEGORIES if code in found)


def public_text(value: str) -> str:
    """Reject likely secrets, formatting controls and template placeholders."""
    if (
        not value.isprintable()
        or not value.strip()
        or "{" in value
        or "}" in value
        or "SECRET" in inspect_instructions(value)
        or re.search(r"[a-zA-Z0-9+/=]{36,}|://|\S+@\S+", value)
    ):
        raise ValueError("Only public, single-line literal metadata is allowed.")
    return value
