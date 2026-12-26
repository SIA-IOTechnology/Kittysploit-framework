#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Context-aware XSS reflection analysis (marker + response-anchored scoring)."""

from __future__ import annotations

import hashlib
import os
import re
import urllib.parse
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Sequence, Tuple

import html

try:
    from bs4 import BeautifulSoup
except ImportError:  # pragma: no cover
    BeautifulSoup = None  # type: ignore

DEFAULT_MARKER_PREFIX = "KSXSS_"
_JS_PROBE = "alert(1)"

BREAKOUT_CHARS = ["<", ">", '"', "'", "`"]

DOM_SOURCES = [
    "location.hash",
    "location.search",
    "location.href",
    "location.pathname",
    "document.URL",
    "document.documentURI",
    "document.referrer",
    "document.cookie",
    "window.name",
    "localStorage",
    "sessionStorage",
    "URLSearchParams",
]
DOM_SINKS = [
    "innerHTML",
    "outerHTML",
    "insertAdjacentHTML",
    "document.write",
    "document.writeln",
    "eval(",
    "setTimeout(",
    "setInterval(",
    "Function(",
    "execScript",
    ".src=",
    "$(",
    ".html(",
    ".append(",
    ".after(",
    ".before(",
    "location.assign",
    "location.replace",
]

_CTX_LABELS = {
    "html": "HTML",
    "rawelem": "HTML",
    "comment": "Comment",
    "attr_dq": "Attr",
    "attr_sq": "Attr",
    "attr_unquoted": "Attr",
    "attr_bare": "Attr",
    "js_sq": "JS",
    "js_dq": "JS",
    "js_bt": "JS",
    "js_bare": "JS",
    "js_comment": "JS",
    "unknown": "Unknown",
}
_EXECUTABLE_KINDS = frozenset(_CTX_LABELS) - {"unknown"}

GENERIC_PROBE_PAYLOADS = [
    "<svg onload=alert(1)>",
    "<img src=x onerror=alert(1)>",
    '"><svg onload=alert(1)>',
    "'><img src=x onerror=alert(1)>",
    '";alert(1);//',
    "';alert(1);//",
    "</script><svg onload=alert(1)>",
    "--><svg onload=alert(1)>",
]

_T_HTML = [
    "<svg onload=__J__>",
    "<img src=x onerror=__J__>",
    "<details open ontoggle=__J__>",
    "</title><svg onload=__J__>",
    "<input autofocus onfocus=__J__>",
]
_T_ATTR_DQ = ['"><svg onload=__J__>', '"><img src=x onerror=__J__>']
_T_ATTR_SQ = ["'><svg onload=__J__>", "'><img src=x onerror=__J__>"]
_T_ATTR_UNQ = [" onmouseover=__J__ x=", "><svg onload=__J__>"]
_T_ATTR_BARE = _T_ATTR_UNQ
_T_JS_SQ = ["';__J__;//", "\\';__J__;//"]
_T_JS_DQ = ['";__J__;//', '\\";__J__;//']
_T_JS_BT = ["`;__J__;//", "${__J__}"]
_T_JS_BARE = [";__J__;//", "__J__;"]
_T_JS_COMMENT = [";__J__;//", "-->;__J__;//"]
_T_COMMENT = ["--><svg onload=__J__>", "--><img src=x onerror=__J__>"]
_T_RAWELEM = [
    "</textarea><svg onload=__J__>",
    "</title><svg onload=__J__>",
]
_T_GENERIC = [
    '"><svg onload=__J__>',
    "'><svg onload=__J__>",
    "<svg onload=__J__>",
    "';__J__;//",
    '";__J__;//',
    "</script><svg onload=__J__>",
    "--><svg onload=__J__>",
]

EXPLOIT_TEMPLATES: Dict[str, List[str]] = {
    "html": _T_HTML,
    "attr_dq": _T_ATTR_DQ,
    "attr_sq": _T_ATTR_SQ,
    "attr_unquoted": _T_ATTR_UNQ,
    "attr_bare": _T_ATTR_BARE,
    "js_sq": _T_JS_SQ,
    "js_dq": _T_JS_DQ,
    "js_bt": _T_JS_BT,
    "js_bare": _T_JS_BARE,
    "js_comment": _T_JS_COMMENT,
    "comment": _T_COMMENT,
    "rawelem": _T_RAWELEM,
    "unknown": _T_GENERIC,
}


@dataclass
class ContextInfo:
    kind: str
    tag: str = ""
    attr: str = ""
    quote: str = ""
    detail: str = ""


def marker_token(prefix: str = DEFAULT_MARKER_PREFIX) -> str:
    rnd = hashlib.sha1(os.urandom(16)).hexdigest()[:8]
    return f"{prefix}{rnd}"


def wrap_probe_value(marker: str, payload: str) -> str:
    return f"{marker}{payload}{marker}"


def ctx_label(kind: str) -> str:
    return _CTX_LABELS.get(kind, "Unknown")


def reflection_style(resp_text: str, token: str) -> Tuple[str, int]:
    """Return (style, index) where style is raw|html|url|double-url|none."""
    text = resp_text or ""
    idx = text.find(token)
    if idx != -1:
        return ("raw", idx)
    idx = text.find(html.escape(token))
    if idx != -1:
        return ("html", idx)
    url1 = urllib.parse.quote(token, safe="")
    idx = text.find(url1)
    if idx != -1:
        return ("url", idx)
    idx = text.find(urllib.parse.quote(url1, safe=""))
    if idx != -1:
        return ("double-url", idx)
    return ("none", -1)


def _locate_payload(
    resp_text: str,
    token: Optional[str],
    payload: str,
) -> Optional[Tuple[int, bool]]:
    if not payload:
        return None
    escaped = html.escape(payload)
    windows: List[Tuple[int, int]] = []
    if token:
        ti = resp_text.find(token)
        if ti != -1:
            windows.append((max(0, ti - 400), min(len(resp_text), ti + len(payload) + 400)))
    windows.append((0, len(resp_text)))

    for start, end in windows:
        chunk = resp_text[start:end]
        i = chunk.find(payload)
        if i != -1:
            return start + i, False
    for start, end in windows:
        chunk = resp_text[start:end]
        i = chunk.find(escaped)
        if i != -1:
            return start + i, True
    return None


def classify_payload(
    resp_text: str,
    token: str,
    payload: str,
    kind: str,
) -> Tuple[str, str, str]:
    """Return (severity, confidence, note) from the response body."""
    hit = _locate_payload(resp_text, token, payload)
    if hit is None:
        style, _ = reflection_style(resp_text, token)
        if style == "raw":
            return ("Low", "Tentative", "Marker reflected raw but payload was modified or filtered")
        if style != "none":
            return ("Info", "Tentative", f"Marker reflected as '{style}'; payload fully mangled")
        return ("Info", "Tentative", "Payload absent from response")

    idx, is_escaped = hit
    if is_escaped:
        return ("Low", "Tentative", f"Payload reflected but HTML-escaped ({kind} context)")

    reflected_slice = resp_text[idx : idx + len(payload)]
    survivors = [c for c in BREAKOUT_CHARS if c in reflected_slice]
    label = ctx_label(kind)
    if not survivors:
        return (
            "Medium",
            "Tentative",
            f"Payload reflected verbatim in {label} but carries no breakout character",
        )
    if kind not in _EXECUTABLE_KINDS:
        return (
            "Medium",
            "Tentative",
            f"Payload reflected unescaped, context unrecognised; breakout intact: {''.join(survivors)}",
        )
    opener = payload[0] if payload and payload[0] in BREAKOUT_CHARS else "none"
    return (
        "High",
        "Firm",
        f"Payload reflected unescaped in {label} context; opener '{opener}', "
        f"breakout intact: {''.join(survivors)}",
    )


_A_BARE, _A_NAME, _A_EQ, _A_UNQ, _A_DQ, _A_SQ = "bare", "name", "eq", "unquoted", "dq", "sq"


def _scan_js_state(code: str) -> Optional[str]:
    state: Optional[str] = None
    i, n = 0, len(code)
    while i < n:
        ch = code[i]
        if state is None:
            if ch == "/" and i + 1 < n and code[i + 1] == "/":
                j = code.find("\n", i)
                if j == -1:
                    break
                i = j + 1
                continue
            if ch == "/" and i + 1 < n and code[i + 1] == "*":
                j = code.find("*/", i)
                if j == -1:
                    break
                i = j + 2
                continue
            if ch in "'\"`":
                state = ch
        else:
            if ch == "\\":
                i += 2
                continue
            if ch == state:
                state = None
        i += 1
    return state


def _scan_attr_state(frag: str) -> Tuple[str, str, str]:
    m = re.match(r"<\s*[a-zA-Z][\w:-]*", frag)
    rest = frag[m.end() :] if m else frag
    state = _A_BARE
    attr = ""
    name = ""
    quote = ""

    for ch in rest:
        if state in (_A_DQ, _A_SQ):
            if ch == quote:
                state, quote = _A_BARE, ""
            continue
        if state == _A_UNQ:
            if ch.isspace() or ch == ">":
                state = _A_BARE
            continue
        if state == _A_NAME:
            if ch == "=":
                attr = name
                name = ""
                state = _A_EQ
            elif ch.isspace() or ch == ">":
                state = _A_BARE
            else:
                name += ch
            continue
        if state == _A_EQ:
            if ch in "\"'":
                state = _A_DQ if ch == '"' else _A_SQ
                quote = ch
            elif ch == ">":
                state = _A_BARE
            elif not ch.isspace():
                state = _A_UNQ
            continue
        if ch == "=":
            state = _A_EQ
        elif ch == ">":
            state = _A_BARE
        elif ch in "\"'":
            state = _A_DQ if ch == '"' else _A_SQ
            quote = ch
        elif not ch.isspace():
            state = _A_NAME
            name = ch

    return state, attr, quote


def deep_context(html_text: str, idx: int) -> ContextInfo:
    left = html_text[max(0, idx - 900) : idx]
    low = left.lower()

    for tag in ("textarea", "title", "xmp", "noscript"):
        o, c = low.rfind(f"<{tag}"), low.rfind(f"</{tag}")
        if o != -1 and o > c:
            return ContextInfo(kind="rawelem", tag=tag, detail=f"inside <{tag}> raw-text element")

    so, sc = low.rfind("<script"), low.rfind("</script")
    if so != -1 and so > sc:
        code = left[so:]
        gt = code.find(">")
        code = code[gt + 1 :] if gt != -1 else ""
        if low.rfind("<!--") > low.rfind("-->"):
            return ContextInfo(kind="js_comment", tag="script", detail="inside <!-- --> within <script>")
        state = _scan_js_state(code)
        if state == "'":
            return ContextInfo(kind="js_sq", tag="script", quote="'", detail="inside single-quoted JS string")
        if state == '"':
            return ContextInfo(kind="js_dq", tag="script", quote='"', detail="inside double-quoted JS string")
        if state == "`":
            return ContextInfo(kind="js_bt", tag="script", quote="`", detail="inside JS template literal")
        return ContextInfo(kind="js_bare", tag="script", detail="inside <script> code block")

    if low.rfind("<!--") > low.rfind("-->"):
        return ContextInfo(kind="comment", detail="inside an HTML comment")

    lt, gt2 = left.rfind("<"), left.rfind(">")
    if lt > gt2:
        frag = left[lt:]
        m = re.match(r"<\s*([a-zA-Z][\w:-]*)", frag)
        tag = m.group(1).lower() if m else ""
        state, attr, quote = _scan_attr_state(frag)
        if state == _A_DQ:
            return ContextInfo(kind="attr_dq", tag=tag, attr=attr, quote='"', detail=f'inside "{attr}" value')
        if state == _A_SQ:
            return ContextInfo(kind="attr_sq", tag=tag, attr=attr, quote="'", detail=f"inside '{attr}' value")
        if state in (_A_UNQ, _A_EQ):
            return ContextInfo(kind="attr_unquoted", tag=tag, attr=attr, detail=f"inside unquoted {attr} value")
        return ContextInfo(kind="attr_bare", tag=tag, detail=f"between attributes of <{tag}>")

    return ContextInfo(kind="html", detail="HTML body text")


def detect_context(html_text: str, idx: int) -> str:
    return ctx_label(deep_context(html_text, idx).kind)


def payloads_for_context(kind: str, *, max_payloads: int = 8, js_snippet: str = _JS_PROBE) -> List[str]:
    base = EXPLOIT_TEMPLATES.get(kind) or _T_GENERIC
    seen: set[str] = set()
    out: List[str] = []
    for template in base:
        payload = template.replace("__J__", js_snippet)
        if payload in seen:
            continue
        seen.add(payload)
        out.append(payload)
        if len(out) >= max(1, max_payloads):
            break
    return out


def severity_to_finding_level(severity: str) -> str:
    mapping = {"High": "high", "Medium": "medium", "Low": "low", "Info": "info"}
    return mapping.get(str(severity or "").title(), "info")


def is_actionable_severity(severity: str) -> bool:
    return str(severity or "").title() in {"High", "Medium", "Low"}


def analyze_wrapped_payload_hit(
    response_text: str,
    *,
    marker: str,
    payload: str,
    context_kind: str,
) -> Dict[str, Any]:
    severity, confidence, note = classify_payload(response_text, marker, payload, context_kind)
    vulnerable = is_actionable_severity(severity) and severity != "Info"
    return {
        "severity": severity,
        "confidence": confidence,
        "note": note,
        "context": ctx_label(context_kind),
        "context_kind": context_kind,
        "vulnerable": vulnerable,
        "xss_type": "Reflected XSS" if vulnerable and severity in {"High", "Medium"} else "Potential XSS",
    }


def _legacy_context_tags(kind: str) -> List[str]:
    if kind.startswith("js_") or kind == "js_comment":
        return ["script_block"]
    if kind.startswith("attr"):
        return ["attribute_event"]
    if kind == "comment":
        return ["html_comment"]
    if kind in ("html", "rawelem", "unknown"):
        return ["html_body"]
    return ["html_body"]


def analyze_parameter_reflection(
    param_name: str,
    value: str,
    response_body: str,
) -> Optional[Dict[str, Any]]:
    """Single-parameter reflection summary for agents and passive checks."""
    if not param_name or not value or len(str(value)) < 3:
        return None
    val_str = str(value)
    body = response_body or ""
    if val_str not in body:
        return None

    style, idx = reflection_style(body, val_str)
    if style == "none":
        idx = body.find(val_str)
        if idx < 0:
            return None
        style = "raw"

    ctx = deep_context(body, idx)
    contexts = _legacy_context_tags(ctx.kind)
    likely = style == "raw" and ctx.kind in _EXECUTABLE_KINDS
    return {
        "param": param_name,
        "value_reflected": val_str,
        "contexts": contexts,
        "reflection_style": style,
        "injection_context": ctx_label(ctx.kind),
        "context_kind": ctx.kind,
        "context_detail": ctx.detail,
        "is_likely_vulnerable": likely,
        "dom_xss_score": 8 if likely else (5 if style == "raw" else 2),
    }


def reflection_contexts_for_params(
    params: Sequence[Dict[str, Any]],
    response_body: str,
) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for p in params or []:
        item = analyze_parameter_reflection(
            str(p.get("name") or ""),
            str(p.get("value") or ""),
            response_body,
        )
        if item:
            out.append(item)
    return out


def scan_dom_script_sinks(
    html_text: str,
    url: str = "",
    *,
    status_code: int = 0,
) -> List[Dict[str, Any]]:
    if not html_text or BeautifulSoup is None:
        return []
    findings: List[Dict[str, Any]] = []
    try:
        soup = BeautifulSoup(html_text, "lxml")
    except Exception:
        soup = BeautifulSoup(html_text, "html.parser")
    for script in soup.find_all("script"):
        code = script.string or script.get_text() or ""
        if not code:
            continue
        sources = [s for s in DOM_SOURCES if s in code]
        sinks = [s for s in DOM_SINKS if s in code]
        if not (sources and sinks):
            continue
        snippet = code.strip().replace("\n", " ")[:240]
        findings.append(
            {
                "url": url,
                "method": "GET",
                "location": "dom",
                "param": ",".join(sources[:3]),
                "context": "JS",
                "severity": "Low",
                "confidence": "Tentative",
                "vulnerable": True,
                "xss_type": "Potential DOM XSS",
                "note": f"source({', '.join(sources[:3])}) -> sink({', '.join(sinks[:3])})",
                "evidence_snippet": snippet,
                "status_code": status_code,
                "indicators": ["dom_source_sink"],
            }
        )
    return findings


HEADER_REFLECTION_CANDIDATES = [
    "Referer",
    "X-Forwarded-For",
    "X-Api-Version",
    "X-Request-ID",
    "X-Origin",
]


def summarize_header_reflection(
    header_name: str,
    token: str,
    response_text: str,
    *,
    status_code: int = 0,
) -> Optional[Dict[str, Any]]:
    """Marker-based header reflection probe (discovery phase)."""
    text = response_text or ""
    style, idx = reflection_style(text, token)
    if style == "none":
        return None
    ctx = deep_context(text, idx)
    severity = "Medium" if style == "raw" else "Info"
    return {
        "location": "header",
        "param": header_name,
        "reflection_style": style,
        "context_kind": ctx.kind,
        "context": ctx_label(ctx.kind),
        "severity": severity,
        "confidence": "Firm",
        "marker": token,
        "evidence_idx": idx,
        "status_code": status_code,
        "evidence_snippet": text[max(0, idx - 80) : idx + 80] if idx >= 0 else "",
        "note": f"Header '{header_name}' reflects ({style}) in {ctx_label(ctx.kind)}",
    }


def max_severity(findings: Sequence[Dict[str, Any]]) -> str:
    order = {"High": 0, "Medium": 1, "Low": 2, "Info": 3}
    best = "Info"
    for f in findings or []:
        sev = str(f.get("severity") or "Info").title()
        if order.get(sev, 9) < order.get(best, 9):
            best = sev
    return best