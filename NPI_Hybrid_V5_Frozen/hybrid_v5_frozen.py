"""Frozen Hybrid V5 - NPI Detection Framework."""
import re
import ipaddress
import spacy
from pathlib import Path
from dataclasses import dataclass

BASE_DIR = Path(__file__).resolve().parent
nlp_v3 = spacy.load(BASE_DIR / "ner_model")

@dataclass(frozen=True)
class Span:
    start: int
    end: int
    label: str
    source: str

PRIORITY_V2 = {'TOKEN': 100, 'URL': 95, 'MAC': 90, 'IPV4': 85, 'IPV6': 85, 'HOST': 80, 'PORT': 75, 'USER': 70}
RE_DOMAIN = re.compile('\\b(?:[A-Za-z0-9-]+\\.)+[A-Za-z]{2,63}\\b', 32)
RE_ENDPOINT_V4 = re.compile('(?<![\\w.])((?:\\d{1,3}\\.){3}\\d{1,3}):(\\d{1,5})(?![\\d.])', 32)
RE_HDFS_METHOD_V5 = re.compile('\\bNameSystem\\.[A-Za-z_][A-Za-z0-9_]*\\b', 32)
RE_HOST_KV = re.compile('\\b(?:host|hostname|server|client|src|dst)=([A-Za-z0-9_.-]+)', 32)
RE_IPV4 = re.compile('\\b(?:\\d{1,3}\\.){3}\\d{1,3}\\b', 32)
RE_IPV6 = re.compile('\\b(?:[A-Fa-f0-9]{1,4}:){2,7}[A-Fa-f0-9]{1,4}\\b', 32)
RE_IPV6_ENDPOINT_V5 = re.compile('(?<![A-Za-z0-9:])((?:[A-Fa-f0-9]{1,4}:){7}[A-Fa-f0-9]{1,4}):(\\d{1,5})(?=:[A-Za-z_])', 32)
RE_JWT = re.compile('\\b[A-Za-z0-9_-]{10,}\\.[A-Za-z0-9_-]{10,}\\.[A-Za-z0-9_-]{10,}\\b', 32)
RE_MAC = re.compile('\\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\\b', 32)
RE_PATH_USER_V5 = re.compile('(?<=/user/)([A-Za-z_][A-Za-z0-9_.-]*)(?=/)', 32)
RE_PORT = re.compile('\\b(?:port\\s+|port\\s*[:=]\\s*)(\\d{1,5})\\b', 34)
RE_SESSION_V4 = re.compile('\\b(?:session(?:\\s*id)?|sessionid)\\s*(?:[:=]\\s*)?(0x[0-9a-fA-F]+)\\b', 34)
RE_SOFTWARE_CLASS_V4 = re.compile('^[A-Za-z_][A-Za-z0-9_$]*(?:\\.[A-Za-z_][A-Za-z0-9_$]*)+$', 32)
RE_SYSLOG_HOST = re.compile('^[A-Z][a-z]{2}\\s+\\d{1,2}\\s+\\d{2}:\\d{2}:\\d{2}\\s+([A-Za-z0-9][A-Za-z0-9_.-]*)\\s+[A-Za-z0-9_./-]+(?:\\[\\d+\\])?:', 32)
RE_THUNDERBIRD_HOST_V4 = re.compile('^(?:\\S+)\\s+\\d+\\s+\\d{4}\\.\\d{2}\\.\\d{2}\\s+([A-Za-z0-9][A-Za-z0-9_.-]*)\\s+[A-Z][a-z]{2}\\s+\\d{1,2}\\s+\\d{2}:\\d{2}:\\d{2}\\s+', 32)
RE_TIME = re.compile('\\b\\d{1,2}:\\d{2}:\\d{2}\\b', 32)
RE_TOKEN_KV = re.compile('\\b(?:token|apikey|api_key|access_token|session|sid|bearer)\\s*[:=]\\s*([A-Za-z0-9._-]{6,})\\b', 34)
RE_URL = re.compile('\\bhttps?://[^\\s]+', 32)
RE_USER_V2 = [re.compile('\\bInvalid user\\s+([^\\s]+)', 34), re.compile('\\bFailed password for (?:invalid user\\s+)?([^\\s]+)', 34), re.compile('\\bAccepted \\w+ for\\s+([^\\s]+)', 34), re.compile('\\bsession (?:opened|closed) for user\\s+([^\\s]+)', 34), re.compile('\\b(?:user|username|ruser|logname)=([^\\s;]+)', 34), re.compile('\\bToo many authentication failures for\\s+([^\\s]+)', 34)]

def detect_syslog_host(text):
    spans = []

    match = RE_SYSLOG_HOST.match(text)

    if match:
        spans.append(
            (match.start(1), match.end(1), "HOST")
        )

    return spans


def detect_port(text):

    spans = []

    for match in RE_PORT.finditer(text):

        port = int(match.group(1))

        if 0 <= port <= 65535:

            spans.append(
                (match.start(1), match.end(1), "PORT")
            )

    return spans


def detect_user_v2(text):

    spans = set()

    for pattern in RE_USER_V2:

        for match in pattern.finditer(text):

            start, end = match.span(1)

            while end > start and text[end-1] in ")]}:;,.\"'":
                end -= 1

            if start < end:
                spans.add((start, end, "USER"))

    return sorted(spans)


def improved_regex_additions(text):

    spans = []

    detectors_v2 = [
        (detect_syslog_host, "regex_host_v2"),
        (detect_port, "regex_port_v2"),
        (detect_user_v2, "regex_user_v2")
    ]

    for detector, source in detectors_v2:

        for start, end, label in detector(text):

            spans.append(
                Span(start, end, label, source)
            )

    return spans


def structured_regex_v2(text):

    spans = []

    patterns = [
        (RE_IPV4, "IPV4", 0),
        (RE_IPV6, "IPV6", 0),
        (RE_MAC, "MAC", 0),
        (RE_URL, "URL", 0),
        (RE_HOST_KV, "HOST", 1),
        (RE_DOMAIN, "HOST", 0),
        (RE_TOKEN_KV, "TOKEN", 1),
        (RE_JWT, "TOKEN", 0)
    ]

    for pattern, label, group in patterns:

        for match in pattern.finditer(text):

            start, end = match.span(group)

            if label in {"URL", "HOST", "TOKEN"}:
                while end > start and text[end-1] in ")]}:;,.\"'":
                    end -= 1

            value = text[start:end]

            if not value:
                continue

            if label in {"IPV4", "IPV6"}:

                if RE_TIME.fullmatch(value):
                    continue

                try:
                    ip = ipaddress.ip_address(value)

                    if label != f"IPV{ip.version}":
                        continue

                except ValueError:
                    continue

            spans.append(
                Span(start, end, label, "regex_structured")
            )

    return spans


def resolve_overlaps_v2(spans):

    ranked = sorted(
        spans,
        key=lambda s: (
            -PRIORITY_V2.get(s.label, 0),
            -(s.end - s.start),
            s.source == "ner",
            s.start
        )
    )

    kept = []

    for span in ranked:

        overlap = any(
            span.start < other.end
            and span.end > other.start
            for other in kept
        )

        if not overlap:
            kept.append(span)

    return sorted(kept, key=lambda s: s.start)


def detect_endpoint_ports_v4(text):

    spans = []

    for match in RE_ENDPOINT_V4.finditer(text):

        ip = match.group(1)
        port = int(match.group(2))

        try:
            ipaddress.IPv4Address(ip)
        except ValueError:
            continue

        if 0 <= port <= 65535:

            spans.append(
                Span(
                    match.start(2),
                    match.end(2),
                    "PORT",
                    "regex_endpoint_port_v4"
                )
            )

    return spans


def detect_thunderbird_host_v4(text):

    spans = []

    match = RE_THUNDERBIRD_HOST_V4.search(text)

    if not match:
        return spans

    host = match.group(1)

    spans.append(
        Span(
            match.start(1),
            match.end(1),
            "HOST",
            "regex_thunderbird_host_v4"
        )
    )

    # Detect repeated hostname after @
    repeated_pattern = re.compile(
        r"(?<=@)" + re.escape(host) +
        r"(?![A-Za-z0-9_.-])"
    )

    for repeated in repeated_pattern.finditer(text):

        spans.append(
            Span(
                repeated.start(),
                repeated.end(),
                "HOST",
                "regex_thunderbird_host_v4"
            )
        )

    return spans


def detect_session_tokens_v4(text):

    spans = []

    for match in RE_SESSION_V4.finditer(text):

        spans.append(
            Span(
                match.start(1),
                match.end(1),
                "TOKEN",
                "regex_session_v4"
            )
        )

    return spans


def is_software_class_v4(value):

    if not RE_SOFTWARE_CLASS_V4.fullmatch(value):
        return False

    parts = value.split(".")

    return any(
        part[0].isupper()
        for part in parts[1:]
    )


def is_valid_username_v4(value):

    if not value or not value.strip():
        return False

    # Require at least one letter or digit
    if not any(char.isalnum() for char in value):
        return False

    return True


def ner_v4_pred(text):

    spans = []

    for ent in nlp_v3(text).ents:

        if ent.label_ != "USER":
            continue

        if not is_valid_username_v4(ent.text):
            continue

        spans.append(
            Span(
                ent.start_char,
                ent.end_char,
                "USER",
                "ner"
            )
        )

    return spans


def resolve_overlaps_v4(spans):

    host_spans = [
        s for s in spans
        if s.label == "HOST"
    ]

    filtered_spans = []

    for span in spans:

        if span.label == "IPV4":

            inside_host = any(
                host.start <= span.start
                and host.end >= span.end
                and (host.end - host.start) >
                    (span.end - span.start)
                for host in host_spans
            )

            if inside_host:
                continue

        filtered_spans.append(span)

    return resolve_overlaps_v2(filtered_spans)


def regex_v4_pred(text):

    # Original structured detection
    spans = structured_regex_v2(text)

    # Previous V2 improvements
    spans += improved_regex_additions(text)

    # New V4 components
    spans += detect_endpoint_ports_v4(text)
    spans += detect_thunderbird_host_v4(text)
    spans += detect_session_tokens_v4(text)

    # Remove potential software-class false positives
    spans = [
        s for s in spans
        if not (
            s.label == "HOST"
            and s.source == "regex_structured"
            and is_software_class_v4(
                text[s.start:s.end]
            )
        )
    ]

    # Improved overlap resolution
    return resolve_overlaps_v4(spans)


def hybrid_v4_pred(text):

    regex_spans = regex_v4_pred(text)

    ner_spans = ner_v4_pred(text)

    return resolve_overlaps_v4(
        regex_spans + ner_spans
    )


def detect_thunderbird_host_v5(text):

    spans = detect_thunderbird_host_v4(text)

    match = RE_THUNDERBIRD_HOST_V4.search(text)

    if not match:
        return spans

    host = match.group(1)

    repeated_pattern = re.compile(
        r"(?<![A-Za-z0-9_.-])"
        + re.escape(host) +
        r"(?![A-Za-z0-9_.-])"
    )

    for repeated in repeated_pattern.finditer(
        text, match.end()
    ):
        spans.append(
            Span(
                repeated.start(),
                repeated.end(),
                "HOST",
                "regex_thunderbird_host_v5"
            )
        )

    return spans


def is_software_class_v5(value):

    if is_software_class_v4(value):
        return True

    if RE_HDFS_METHOD_V5.fullmatch(value):
        return True

    return False


def detect_ipv6_ports_v5(text):

    spans = []

    for match in RE_IPV6_ENDPOINT_V5.finditer(text):

        ip = match.group(1)
        port = int(match.group(2))

        try:
            ipaddress.IPv6Address(ip)
        except ValueError:
            continue

        if 0 <= port <= 65535:

            spans.append(
                Span(
                    match.start(2),
                    match.end(2),
                    "PORT",
                    "regex_ipv6_port_v5"
                )
            )

    return spans


def detect_path_users_v5(text):

    spans = []

    for match in RE_PATH_USER_V5.finditer(text):

        spans.append(
            Span(
                match.start(1),
                match.end(1),
                "USER",
                "regex_path_user_v5"
            )
        )

    return spans


def regex_v5_pred(text):

    spans = structured_regex_v2(text)

    spans += improved_regex_additions(text)

    spans += detect_endpoint_ports_v4(text)
    spans += detect_thunderbird_host_v5(text)
    spans += detect_session_tokens_v4(text)

    spans += detect_ipv6_ports_v5(text)
    spans += detect_path_users_v5(text)

    spans = [
        s for s in spans
        if not (
            s.label == "HOST"
            and s.source == "regex_structured"
            and is_software_class_v5(
                text[s.start:s.end]
            )
        )
    ]

    return resolve_overlaps_v4(spans)


def hybrid_v5_pred(text):

    regex_spans = regex_v5_pred(text)
    ner_spans = ner_v4_pred(text)

    return resolve_overlaps_v4(
        regex_spans + ner_spans
    )

