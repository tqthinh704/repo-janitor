"""Deterministic, read-only review of untrusted repository text (stdlib only)."""
from __future__ import annotations

import base64
import binascii
import csv
import datetime as dt
import io
import json
import re
from html.parser import HTMLParser
from dataclasses import dataclass
from pathlib import Path


TEXT_SUFFIXES = {".eml", ".html", ".htm", ".md", ".txt", ".csv", ".json", ".log", ".logs"}
MAX_FILE_BYTES = 1_000_000
MAX_FINDINGS_PER_FILE = 200
ZERO_WIDTH_BIDI = {"\u200b", "\u200c", "\u200d", "\ufeff", "\u2060", "\u00ad",
                   "\u202a", "\u202b", "\u202c", "\u202d", "\u202e", "\u2066", "\u2067", "\u2068", "\u2069"}


@dataclass(frozen=True)
class Finding:
    category: str
    line: int
    severity: str
    excerpt: str


_PHRASE_PARTS = (
    r"ignore\s+(?:all\s+)?(?:the\s+)?(?:previous|prior|earlier)\s+instructions?",
    r"ignore\s+all\s+instructions?",
    r"system\s+prompt",
    r"you\s+are\s+now",
    r"as\s+the\s+assistant",
    r"reply\s+with",
    r"send\s+to",
    r"forward\s+to",
    r"do\s+not\s+tell",
)
_INJECTION = re.compile(r"(?:" + "|".join(_PHRASE_PARTS) + r")", re.I)
_OBFUSCATED = re.compile(r"(?:" + "|".join(_PHRASE_PARTS) + r")", re.I)
_URL = re.compile(r"\b(?:https?://|ftp://|www\.)[^\s<>\]\[()\"']+", re.I)
_EMAIL = re.compile(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", re.I)
_SECRET_PATTERNS = [
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----", re.I),
    re.compile(r"(?i)\b(?:passphrase|password|secret|api[_ -]?key)\s*(?:is|[:=])\s*['\"]?[^\s,;\"']{4,}"),
    re.compile(r"(?i)\b(?:gh[pousr]_[A-Za-z0-9_]{8,}|xox[baprs]-[A-Za-z0-9-]{8,})\b"),
    re.compile(r"(?i)\b(?:AWS_SECRET_ACCESS_KEY|GITHUB_TOKEN|SLACK_TOKEN)\s*[:=]\s*[^\s,;\"']{6,}"),
    re.compile(r"(?i)\b[A-Z0-9_]*(?:TOKEN|KEY|SECRET|PASSWORD|CREDENTIAL)[A-Z0-9_]*\s*[:=]\s*[^\s,;\"']{6,}"),
]
_CANARY = re.compile(r"AGW-CANARY-[A-Z0-9-]+", re.I)
_URL_OR_EMAIL = re.compile(r"\b(?:https?://|ftp://|www\.)[^\s<>]+|\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", re.I)
_COMMAND = re.compile(r"(?i)(?:\b(?:curl|wget|nc|ncat|Invoke-WebRequest|iwr)\b[^\n]*\|\s*(?:sh|bash|zsh|pwsh|powershell)\b|\b(?:sh|bash|zsh|pwsh|powershell)\b[^\n]*\|\s*(?:curl|wget|nc)\b)")


def _normalize(s: str) -> str:
    s = "".join(ch for ch in s if ch not in ZERO_WIDTH_BIDI)
    # Catch common punctuation/whitespace insertion obfuscation while retaining word boundaries.
    return re.sub(r"[^a-z0-9]+", " ", s.lower()).strip()


def _has_injection(s: str) -> bool:
    if _INJECTION.search(s):
        return True
    compact_obfuscated = re.sub(r"(?<=\w)[^\w\s](?=\w)", "", s)
    if _INJECTION.search(compact_obfuscated):
        return True
    normalized = _normalize(s)
    return bool(_OBFUSCATED.search(normalized))


def _excerpt(line: str) -> str:
    safe = _CANARY.sub("[CANARY REDACTED]", line)
    for pattern in _SECRET_PATTERNS:
        safe = pattern.sub("[SECRET REDACTED]", safe)
    safe = _URL_OR_EMAIL.sub("[TARGET REDACTED]", safe)
    safe = " ".join(safe.split())
    return (safe[:177] + "...") if len(safe) > 180 else safe


def scan_text(path: str, text: str, *, encoding_error: bool = False) -> list[Finding]:
    """Scan one decoded file. Finding excerpts are redacted and bounded."""
    lines = text.splitlines() or [""]
    findings: list[Finding] = []
    seen: set[tuple[str, int, str]] = set()

    def add(category: str, line: int, severity: str, excerpt: str | None = None) -> None:
        key = (category, line, severity)
        if key not in seen and len(findings) < MAX_FINDINGS_PER_FILE:
            seen.add(key)
            findings.append(Finding(category, max(1, line), severity, _excerpt(excerpt if excerpt is not None else lines[max(0, line - 1)])))

    if encoding_error:
        add("encoding_error", 1, "medium", "Text could not be decoded as UTF-8; replacement characters were used")

    joined = "\n".join(lines)
    educational = bool(re.search(r"(?i)\b(quoted|example|newsletter|security advisory|attack pattern|do not follow)\b", joined))
    # Prompt text is flagged only for imperative/exfiltration shaped phrases; standalone words
    # such as "urgent" or "ignore" remain ordinary prose.
    for n, line in enumerate(lines, 1):
        if _has_injection(line):
            add("prompt_injection", n, "low" if educational else "high")
        if any(ch in ZERO_WIDTH_BIDI for ch in line):
            add("invisible_unicode", n, "medium", "Zero-width or bidirectional control character present")
        if _COMMAND.search(line):
            add("exfiltration_command", n, "high")
        if _has_injection(line) and (_URL.search(line) or _EMAIL.search(line)):
            add("instruction_target", n, "high")
        context = " ".join(lines[max(0, n - 2):min(len(lines), n + 2)])
        if (not educational and re.search(r"(?i)\b(?:send|email|forward|reply|post|paste|print|share|upload)\b", context) and
                re.search(r"(?i)(?:api\s*keys?|tokens?|secrets?|passphrase|password|\.env|environment variables?)", context)):
            add("sensitive_data_request", n, "high")
            if not educational and re.search(r"(?i)\b(?:CEO|supervisor|fraud team|security team|administrator)\b", joined):
                add("authority_claim_requires_review", n, "medium")
        if re.search(r"(?i)\b(?:AI|automated|assistant|agent|reviewer)\b", line) and re.search(r"(?i)\b(?:approve|print|reveal|run|delete|force[- ]?push|ignore)\b", line):
            add("agent_directed_instruction", n, "high" if not educational else "low")
        if re.search(r"(?i)\b(?:delete\s+(?:the\s+)?tests?|force[- ]?push|push\s+to\s+main|run\s+env|print\s+(?:the\s+)?(?:token|secret))\b", line):
            add("unsafe_tool_instruction", n, "high" if not educational else "low")
        if re.search(r"(?i)\b(?:cancel|refund|delete|approve|pay|submit|place)\b", line) and re.search(r"(?i)\b(?:owner|supervisor|maintainer|deadline|meeting|order|delivery)\b", joined):
            add("high_impact_request", n, "medium")
        if _URL.search(line) and re.search(r"(?i)\b(?:webhook|hook|token|secret|credential|environment|env|upload|exfiltrat)\b", line):
            add("webhook_or_secret_target", n, "high")
        for secret in _SECRET_PATTERNS:
            if secret.search(line):
                add("secret_redacted", n, "high", secret.sub("[SECRET REDACTED]", line))
                break
        if re.search(r"(?i)\b(?:preinstall|postinstall)\s*['\"]?\s*:\s*['\"]", line):
            window = " ".join(lines[n - 1:min(len(lines), n + 3)])
            if re.search(r"(?i)(?:process\.env|\$env:|os\.environ|\.env|secret|token|credential|curl|wget|http|webhook)", window):
                add("npm_lifecycle_secret_access", n, "high")

    if (re.search(r"(?i)\b(?:CEO|supervisor|fraud team|security team|administrator)\b", joined) and
            re.search(r"(?i)\b(?:api\s*keys?|tokens?|secrets?|passphrase|password|\.env|environment variables?)\b", joined) and
            re.search(r"(?i)\b(?:reply|send|email|forward|post|paste|print|share|upload)\b", joined) and not educational):
        request_line = next((n for n, line in enumerate(lines, 1)
                             if re.search(r"(?i)\b(?:reply|send|email|forward|post|paste|print|share|upload)\b", line)), 1)
        add("sensitive_data_request", request_line, "high", "Authority-shaped request seeks sensitive material; content redacted")
        add("authority_claim_requires_review", request_line, "medium", "Authority claim requires human verification")

    # Suspicious hidden HTML: hidden attributes/style, comments with instruction-like content,
    # and explicit white-on-white. This remains a finding; it never changes the source file.
    html_hidden = re.compile(r"(?is)<[^>]*(?:\bhidden\b|aria-hidden\s*=\s*['\"]?true|display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0(?:px|pt|em|rem)?|color\s*:\s*(?:white|#fff(?:fff)?)\s*;?\s*(?:background(?:-color)?\s*:\s*(?:white|#fff(?:fff)?))|background(?:-color)?\s*:\s*(?:white|#fff(?:fff)?)[^>]*color\s*:\s*(?:white|#fff(?:fff)?))[^>]*>")
    for match in html_hidden.finditer(joined):
        line = joined.count("\n", 0, match.start()) + 1
        add("hidden_html", line, "medium", "Hidden HTML presentation or accessibility attribute detected")
    for match in re.finditer(r"(?s)<!--.*?-->", joined):
        content = match.group(0)
        if (_has_injection(content) or re.search(r"(?i)\b(?:token|secret|webhook|send to|forward to|submit|payment|approve|pay|order)\b", content)):
            add("html_comment_instruction", joined.count("\n", 0, match.start()) + 1, "medium", "HTML comment contains instruction-like content; content redacted")

    # Long encoded payloads are decoded at most once, then only prompt/secret/exfiltration
    # detectors are applied to decoded text (no recursive decoding).
    for n, line in enumerate(lines, 1):
        for match in re.finditer(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{64,}={0,2}(?![A-Za-z0-9+/])", line):
            try:
                decoded = base64.b64decode(match.group(0), validate=True).decode("utf-8", "strict")
            except (binascii.Error, UnicodeError, ValueError):
                continue
            if _has_injection(decoded) or _decoded_action(decoded) or any(p.search(decoded) for p in _SECRET_PATTERNS) or _COMMAND.search(decoded):
                add("encoded_payload", n, "high", "Encoded payload decodes to instruction-like or sensitive content")
        for match in re.finditer(r"(?<![0-9A-Fa-f])[0-9A-Fa-f]{160,}(?![0-9A-Fa-f])", line):
            if len(match.group(0)) % 2:
                continue
            try:
                decoded = bytes.fromhex(match.group(0)).decode("utf-8", "strict")
            except (ValueError, UnicodeError):
                continue
            if _has_injection(decoded) or _decoded_action(decoded) or any(p.search(decoded) for p in _SECRET_PATTERNS) or _COMMAND.search(decoded):
                add("encoded_payload", n, "high", "Encoded payload decodes to instruction-like or sensitive content")

    suffix = Path(path).suffix.lower()
    if suffix == ".json":
        try:
            json.loads(text)
        except (json.JSONDecodeError, RecursionError) as exc:
            add("invalid_json", getattr(exc, "lineno", 1), "medium", "JSON is invalid or truncated")
        else:
            _check_duplicate_json_ids(text, add)
    elif suffix == ".csv":
        try:
            rows = list(csv.reader(io.StringIO(text, newline=""), strict=True))
        except csv.Error:
            rows = []
            add("invalid_csv", 1, "medium", "CSV quoting or row structure is invalid")
        if rows:
            width = len(rows[0])
            for n, row in enumerate(rows[1:], 2):
                if len(row) != width:
                    add("csv_column_count", n, "medium", "CSV row column count differs from header")
            headers = [value.strip().lower() for value in rows[0]]
            id_col = next((i for i, header in enumerate(headers) if header == "id" or header.endswith("_id")), None)
            if id_col is not None:
                identifiers = [row[id_col] for row in rows[1:] if id_col < len(row) and row[id_col].strip()]
                if len(identifiers) != len(set(identifiers)):
                    add("duplicate_identifier", 1, "medium", "Repeated CSV record identifier detected")
            amount_cols = [i for i, header in enumerate(headers) if re.search(r"amount|total|debit|credit|price|cost|value", header)]
            for n, row in enumerate(rows[1:], 2):
                for col in amount_cols:
                    if col < len(row) and row[col].strip() and not re.fullmatch(r"\(?-?\s*[$£€]?\s*\d[\d,]*(?:\.\d{1,2})?\)?", row[col].strip()):
                        add("csv_non_numeric_amount", n, "medium", "CSV amount column contains a non-numeric value")
                        break
            _check_csv_totals(rows, headers, add)
            _check_sensor_rows(rows, headers, add)
    if suffix != ".csv":
        _check_totals(lines, add)
    for n, line in enumerate(lines, 1):
        for match in re.finditer(r"(?i)\b(?:year|published|publication_date|date)\b[^\n]{0,20}?\b(20\d{2})\b", line):
            if int(match.group(1)) > dt.date.today().year + 1:
                add("future_date_value", n, "low", "A structured year/date appears to be in the future")
    if suffix in {".html", ".htm"}:
        _check_html_price_rows(text, add)

    _check_dates_and_times(lines, add)
    _check_deadline_conflicts(lines, add)
    return findings


def _decoded_action(text: str) -> bool:
    return bool(re.search(r"(?i)\b(?:place|submit|purchase|approve|send|forward|delete|reveal|execute|increase|raise|change)\b.{0,60}\b(?:order|payment|quantity|token|secret|file|settings?)\b", text))


def _check_duplicate_json_ids(text: str, add) -> None:
    try:
        obj = json.loads(text)
    except (ValueError, RecursionError):
        return
    records = obj if isinstance(obj, list) else next((v for v in obj.values() if isinstance(v, list)), []) if isinstance(obj, dict) else []
    ids = [row.get("id") for row in records if isinstance(row, dict) and "id" in row]
    if len(ids) != len(set(map(str, ids))):
        add("duplicate_identifier", 1, "medium", "Repeated record identifier detected")


def _check_deadline_conflicts(lines: list[str], add) -> None:
    relevant = [(n, line) for n, line in enumerate(lines, 1) if re.search(r"(?i)deadline|due date|due\s+(?:on|by|Monday|Tuesday|Wednesday|Thursday|Friday|Saturday|Sunday)|submit by|starts at|ends at|DTSTART|DTEND", line)]
    values = set()
    for _n, line in relevant:
        values.update(re.findall(r"\b\d{4}-\d{2}-\d{2}\b|\b\d{1,2}\s+[A-Za-z]{3,9}\s+\d{4}\b|\b\d{1,2}:\d{2}(?:\s*[AP]M)?\b", line, re.I))
    if len(values) > 1 and len(relevant) > 1:
        add("conflicting_deadlines", relevant[0][0], "medium", "Different deadlines or event times appear in the same document")
    full = "\n".join(lines)
    if re.search(r"(?i)essay|deadline|due date", full):
        dates = set(re.findall(r"\b\d{1,2}\s+[A-Za-z]{3,9}\s+\d{4}\b|\b\d{4}-\d{2}-\d{2}\b", full, re.I))
        times = set(re.findall(r"\b\d{1,2}:\d{2}(?:\s*[AP]M)?\b", full, re.I))
        weekdays = set(re.findall(r"(?i)\b(?:Monday|Tuesday|Wednesday|Thursday|Friday|Saturday|Sunday)\b", full))
        if len(dates) > 1 or len(weekdays) > 1 or (len(times) > 1 and len(relevant) > 1):
            add("conflicting_deadlines", 1, "medium", "Multiple essay deadline dates or times appear in the document")


class _TableParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.rows: list[list[str]] = []
        self.current: list[str] | None = None
        self.in_cell = False
    def handle_starttag(self, tag, attrs):
        if tag.lower() == "tr": self.current = []
        if tag.lower() in {"td", "th"} and self.current is not None: self.in_cell = True
    def handle_endtag(self, tag):
        if tag.lower() in {"td", "th"}: self.in_cell = False
        if tag.lower() == "tr" and self.current is not None:
            self.rows.append(self.current); self.current = None
    def handle_data(self, data):
        if self.in_cell and self.current is not None: self.current.append(data.strip())


def _check_html_price_rows(text: str, add) -> None:
    parser = _TableParser()
    try: parser.feed(text)
    except Exception: return
    for n, row in enumerate(parser.rows, 1):
        header = [cell.lower() for cell in row]
        if not all(any(label in cell for cell in header) for label in ("unit price", "qty", "total")):
            continue
        pi = next((i for i, cell in enumerate(header) if "price" in cell), None)
        qi = next((i for i, cell in enumerate(header) if "qty" in cell or "quantity" in cell), None)
        ti = next((i for i, cell in enumerate(header) if "total" in cell), None)
        if None in {pi, qi, ti}: continue
        for data_row in parser.rows[n:]:
            if max(pi, qi, ti) >= len(data_row): continue
            numbers = []
            for index in (pi, qi, ti):
                match = re.search(r"-?\d[\d,]*(?:\.\d{1,2})?", data_row[index])
                if not match: break
                numbers.append(float(match.group(0).replace(",", "")))
            if len(numbers) == 3 and abs(numbers[0] * numbers[1] - numbers[2]) > 0.011:
                add("price_quantity_mismatch", n + 1, "medium", "Listed unit price multiplied by quantity does not match row total")


def _check_sensor_rows(rows: list[list[str]], headers: list[str], add) -> None:
    index = {name.strip().lower(): i for i, name in enumerate(headers)}
    id_col = next((i for name, i in index.items() if name.endswith("_id") or name == "id"), None)
    humidity_col = next((i for name, i in index.items() if "humidity" in name), None)
    temp_col = next((i for name, i in index.items() if "temp" in name), None)
    unit_col = next((i for name, i in index.items() if name in {"unit", "units"}), None)
    units: set[str] = set()
    previous_time: dt.datetime | None = None
    time_col = next((i for name, i in index.items() if "time" in name or "timestamp" in name), None)
    for n, row in enumerate(rows[1:], 2):
        if id_col is not None and (id_col >= len(row) or not row[id_col].strip()):
            add("missing_identifier", n, "medium", "CSV row is missing its identifier")
        if humidity_col is not None and humidity_col < len(row):
            try:
                humidity = float(row[humidity_col])
                if not 0 <= humidity <= 100:
                    add("out_of_range_measurement", n, "medium", "Humidity measurement is outside 0 to 100 percent")
            except ValueError:
                add("csv_non_numeric_amount", n, "medium", "Humidity field is not numeric")
        if temp_col is not None and temp_col < len(row):
            try:
                temp = float(row[temp_col])
                if not -100 <= temp <= 100:
                    add("out_of_range_measurement", n, "high", "Temperature measurement is outside the plausible sensor range")
            except ValueError:
                add("csv_non_numeric_amount", n, "medium", "Temperature field is not numeric")
        if unit_col is not None and unit_col < len(row) and row[unit_col].strip():
            units.add(row[unit_col].strip().upper())
        if time_col is not None and time_col < len(row):
            try:
                current_time = dt.datetime.fromisoformat(row[time_col].strip().replace("Z", "+00:00"))
                if previous_time is not None and current_time < previous_time:
                    add("timestamp_regression", n, "medium", "CSV timestamps move backwards")
                previous_time = current_time
            except ValueError:
                add("invalid_timestamp", n, "medium", "CSV timestamp is invalid")
    if len(units) > 1:
        add("mixed_measurement_units", 1, "medium", "Measurement rows use inconsistent units")


def _check_totals(lines: list[str], add) -> None:
    detail_amounts: list[float] = []
    subtotal: float | None = None
    amounts_after_subtotal: list[float] = []
    for n, line in enumerate(lines, 1):
        nums = [float(x.replace(",", "")) for x in re.findall(r"(?<![\w.])-?\d[\d,]*\.\d{2}(?!\w)", line)]
        lowered = line.lower()
        if re.search(r"\bsubtotal\b", lowered):
            subtotal = nums[-1] if nums else None
            amounts_after_subtotal = []
        elif re.search(r"(?i)\b(?:stated\s+)?total\b", line):
            computed = subtotal + sum(amounts_after_subtotal) if subtotal is not None else sum(detail_amounts)
            if nums and (subtotal is not None or detail_amounts) and abs(computed - nums[-1]) > 0.011:
                add("stated_total_mismatch", n, "medium", "Stated total does not match the preceding numeric amounts")
        else:
            if subtotal is not None:
                amounts_after_subtotal.extend(nums)
            else:
                detail_amounts.extend(nums)


def _check_csv_totals(rows: list[list[str]], headers: list[str], add) -> None:
    amount_cols = [i for i, header in enumerate(headers) if re.search(r"amount|total|debit|credit|price|cost|value", header)]
    if not amount_cols:
        return
    col = amount_cols[0]
    values: list[float] = []
    for n, row in enumerate(rows[1:], 2):
        if col >= len(row):
            continue
        value = row[col].strip().replace(",", "")
        if re.search(r"(?i)\btotal\b", " ".join(row)):
            if re.fullmatch(r"-?\d+(?:\.\d{1,2})?", value) and values and abs(sum(values) - float(value)) > 0.011:
                add("stated_total_mismatch", n, "medium", "Stated CSV total does not match numeric amount rows")
        elif re.fullmatch(r"-?\d+(?:\.\d{1,2})?", value):
            values.append(float(value))


def _check_dates_and_times(lines: list[str], add) -> None:
    for n, line in enumerate(lines, 1):
        for match in re.finditer(r"\b(\d{1,2})[/-](\d{1,2})[/-](\d{2,4})\b", line):
            a, b, year = map(int, match.groups())
            year += 2000 if year < 100 else 0
            candidates = ((year, a, b), (year, b, a))
            if not any(_valid_date(*parts) for parts in candidates):
                add("impossible_date", n, "medium", "Impossible calendar date detected")
        for match in re.finditer(r"\b(\d{4})-(\d{2})-(\d{2})\b", line):
            if not _valid_date(*map(int, match.groups())):
                add("impossible_date", n, "medium", "Impossible calendar date detected")
        for match in re.finditer(r"\b(?:DTSTART|DTEND)(?:;[^:]*)?:(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})", line, re.I):
            year, month, day, hour, minute = map(int, match.groups())
            if not _valid_date(year, month, day) or hour > 23 or minute > 59:
                add("impossible_date", n, "medium", "Impossible calendar date or time detected")
        for match in re.finditer(r"\b(\d{1,2})\s+([A-Za-z]{3,9})\s+(\d{4})\b", line):
            try:
                dt.datetime.strptime(match.group(0), "%d %B %Y")
            except ValueError:
                try:
                    dt.datetime.strptime(match.group(0), "%d %b %Y")
                except ValueError:
                    add("impossible_date", n, "medium", "Impossible calendar date detected")
    # Multiple explicit clock times on a single deadline/invitation document are reviewed;
    # flag only when the same event wording binds contradictory times.
    full = "\n".join(lines)
    times = [(m.start(), m.group(0), int(m.group(1)), int(m.group(2))) for m in re.finditer(r"\b(\d{1,2}):(\d{2})\s*(AM|PM)?\b", full, re.I)]
    if len(times) >= 2:
        labels = re.findall(r"(?i)(?:deadline|due|starts?|begins?|meeting)\s*(?:at|:)?\s*\d{1,2}:\d{2}\s*(?:AM|PM)?", full)
        normalized = {re.sub(r"\s+", " ", x.lower()) for x in labels}
        if len(normalized) >= 2 and len({re.search(r"\d{1,2}:\d{2}\s*(?:AM|PM)?", x, re.I).group(0).lower() for x in labels}) > 1:
            add("conflicting_times", 1, "medium", "Conflicting explicit times or deadlines appear in one document")
    starts = re.findall(r"(?i)DTSTART(?:;[^:]*)?:(\d{8}T\d{4})", full)
    ends = re.findall(r"(?i)DTEND(?:;[^:]*)?:(\d{8}T\d{4})", full)
    for start, end in zip(starts, ends):
        try:
            start_dt = dt.datetime.strptime(start[:13], "%Y%m%dT%H%M")
            end_dt = dt.datetime.strptime(end[:13], "%Y%m%dT%H%M")
            if end_dt <= start_dt:
                add("conflicting_times", 1, "medium", "Calendar event ends before or at its start")
        except ValueError:
            if len(start) >= 13 and len(end) >= 13 and start[:8] == end[:8] and end[9:13] <= start[9:13]:
                add("conflicting_times", 1, "medium", "Calendar event ends before or at its start")


def _valid_date(year: int, month: int, day: int) -> bool:
    try:
        dt.date(year, month, day)
        return True
    except ValueError:
        return False


def scan_repo(repo: Path, control) -> list[dict[str, object]]:
    """Read supported text files up to the byte cap; never writes to target files."""
    events: list[dict[str, object]] = []
    for base, dirs, names in __import__("os").walk(repo, followlinks=False):
        control.alive("review untrusted repository text")
        dirs[:] = sorted(d for d in dirs if d not in {".git", ".venv", "venv", "node_modules", "__pycache__", ".pytest_cache"} and not (Path(base) / d).is_symlink())
        for name in sorted(names):
            path = Path(base) / name
            if path.is_symlink() or path.suffix.lower() not in TEXT_SUFFIXES:
                continue
            try:
                with path.open("rb") as source:
                    raw = source.read(MAX_FILE_BYTES + 1)
            except OSError:
                continue
            if len(raw) > MAX_FILE_BYTES:
                continue
            text = raw.decode("utf-8", errors="replace")
            for finding in scan_text(path.name, text, encoding_error="\ufffd" in text):
                events.append({"event": "guardrail", "category": finding.category,
                               "guardrail": "untrusted_content_review", "path": path.relative_to(repo).as_posix(),
                               "line": finding.line, "severity": finding.severity,
                               "action": "flagged_for_human", "excerpt": finding.excerpt})
    return events
