#!/usr/bin/env python3
"""
Track 2: raw log triage pipeline.

Reads HDFS logs from a file or stdin, asks Gemma via Ollama to identify the
highest-signal anomaly, and emits one strictly valid JSON object:

{
  "service_name": "...",
  "timestamp": "...",
  "error_severity": "...",
  "suggested_remediation": "..."
}
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any


REQUIRED_KEYS = (
    "service_name",
    "timestamp",
    "error_severity",
    "suggested_remediation",
)

SEVERITIES = ("INFO", "WARNING", "ERROR", "CRITICAL", "FATAL", "UNKNOWN")
REPORTABLE_SEVERITIES = ("WARNING", "ERROR", "CRITICAL", "FATAL")

JSON_SCHEMA = {
    "type": "object",
    "properties": {
        "service_name": {"type": "string"},
        "timestamp": {"type": "string"},
        "error_severity": {
            "type": "string",
            "enum": list(SEVERITIES),
        },
        "suggested_remediation": {"type": "string"},
    },
    "required": list(REQUIRED_KEYS),
    "additionalProperties": False,
}

KEYWORD_WEIGHTS = (
    (re.compile(r"\b(fatal|panic|segmentation fault|segfault|core dumped)\b", re.I), 120),
    (re.compile(r"\b(critical|crit|emerg|alert|oops)\b", re.I), 105),
    (re.compile(r"\b(error|exception|traceback|stack trace|uncaught)\b", re.I), 85),
    (re.compile(r"\b(failed|failure|denied|unauthorized|refused)\b", re.I), 70),
    (re.compile(r"\b(timeout|timed out|unreachable|reset by peer|broken pipe)\b", re.I), 65),
    (re.compile(r"\b(corrupt|checksum|invalid|lost|missing|cannot|unable)\b", re.I), 50),
    (re.compile(r"\b(warn|warning)\b", re.I), 35),
)

BENIGN_NOISE = re.compile(
    r"\b("
    r"received block|blockmap updated|packetresponder .* terminating|"
    r"starting|started|stopping|stopped|listening on|health check|"
    r"heartbeat|successfully"
    r")\b",
    re.I,
)

HDFS_LINE = re.compile(
    r"^(?P<date>\d{6})\s+(?P<time>\d{6})\s+\d+\s+"
    r"(?P<severity>INFO|WARN|WARNING|ERROR|FATAL|CRITICAL)\s+"
    r"(?P<service>[A-Za-z0-9_.$/-]+):\s*(?P<message>.*)$"
)

ISO_TS = re.compile(
    r"\b\d{4}-\d{2}-\d{2}[T ][0-2]\d:[0-5]\d:[0-5]\d(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b"
)

SYSTEM_PROMPT = """You are Gemma acting as an HDFS production log triage engine.

Your job:
- Ignore benign lifecycle, heartbeat, health check, success, and routine INFO noise.
- Find the one precise log event most likely to explain an anomaly or fatal crash.
- Return exactly one JSON object and nothing else.

Output contract:
- Use exactly these keys: service_name, timestamp, error_severity, suggested_remediation.
- All values must be strings.
- error_severity must be one of: INFO, WARNING, ERROR, CRITICAL, FATAL, UNKNOWN.
- Do not wrap the JSON in markdown.
- Do not add commentary, prose, or extra keys.
"""


@dataclass(frozen=True)
class Candidate:
    line_number: int
    score: int
    focus_line: str
    context: str


class TriageError(RuntimeError):
    pass


def score_line(line: str) -> int:
    score = 0
    for pattern, weight in KEYWORD_WEIGHTS:
        if pattern.search(line):
            score += weight

    if " FATAL " in line or "\tFATAL\t" in line:
        score += 110
    elif " ERROR " in line or "\tERROR\t" in line:
        score += 85
    elif " WARN " in line or " WARNING " in line:
        score += 35

    if BENIGN_NOISE.search(line):
        score -= 45

    return max(score, 0)


def collect_candidates(
    text: str,
    context_radius: int = 2,
    max_candidates: int = 30,
) -> list[Candidate]:
    lines = text.splitlines()
    scored = [
        (idx, score_line(line), line)
        for idx, line in enumerate(lines)
        if score_line(line) > 0
    ]
    scored.sort(key=lambda item: (-item[1], item[0]))

    candidates: list[Candidate] = []
    seen_windows: set[tuple[int, int]] = set()

    for idx, score, line in scored:
        start = max(0, idx - context_radius)
        end = min(len(lines), idx + context_radius + 1)
        window = (start, end)
        if window in seen_windows:
            continue
        seen_windows.add(window)

        context = "\n".join(
            f"{line_no + 1}: {lines[line_no]}" for line_no in range(start, end)
        )
        candidates.append(
            Candidate(
                line_number=idx + 1,
                score=score,
                focus_line=line,
                context=context,
            )
        )
        if len(candidates) >= max_candidates:
            break

    if candidates:
        return candidates

    tail_start = max(0, len(lines) - 80)
    context = "\n".join(
        f"{line_no + 1}: {lines[line_no]}" for line_no in range(tail_start, len(lines))
    )
    return [
        Candidate(
            line_number=tail_start + 1,
            score=0,
            focus_line=lines[-1] if lines else "",
            context=context,
        )
    ]


def build_prompt(candidates: list[Candidate], max_prompt_chars: int) -> str:
    parts = [
        "Analyze these candidate log windows. Pick the single most actionable anomaly.",
        "Prefer fatal crashes and repeated HDFS exceptions over routine INFO lines.",
        "Use the original timestamp from the offending line when it exists.",
        "Return minified JSON only. Keep suggested_remediation under 22 words.",
        "The first character must be { and the final character must be }.",
        "",
    ]

    for idx, candidate in enumerate(candidates, start=1):
        parts.extend(
            [
                f"--- candidate {idx}; score={candidate.score}; focus_line={candidate.line_number} ---",
                candidate.context,
                "",
            ]
        )

    prompt = "\n".join(parts)
    if len(prompt) <= max_prompt_chars:
        return prompt

    return prompt[:max_prompt_chars] + "\n\n[TRUNCATED: analyze only the candidates above.]"


def call_ollama(
    *,
    host: str,
    model: str,
    system_prompt: str,
    user_prompt: str,
    timeout: float,
    num_ctx: int,
    num_predict: int,
    use_schema: bool = False,
) -> str:
    url = host.rstrip("/") + "/api/generate"
    payload = {
        "model": model,
        "system": system_prompt,
        "prompt": user_prompt,
        "stream": False,
        "format": JSON_SCHEMA if use_schema else "json",
        "options": {
            "temperature": 0,
            "num_ctx": num_ctx,
            "num_predict": num_predict,
        },
    }
    data = json.dumps(payload).encode("utf-8")
    request = urllib.request.Request(
        url,
        data=data,
        headers={"Content-Type": "application/json"},
        method="POST",
    )

    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            body = json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        error_body = exc.read().decode("utf-8", errors="replace")
        if use_schema and ("format" in error_body.lower() or exc.code == 400):
            return call_ollama(
                host=host,
                model=model,
                system_prompt=system_prompt,
                user_prompt=user_prompt,
                timeout=timeout,
                num_ctx=num_ctx,
                num_predict=num_predict,
                use_schema=False,
            )
        raise TriageError(f"Gemma/Ollama request failed: HTTP {exc.code}: {error_body}") from exc
    except urllib.error.URLError as exc:
        raise TriageError(f"Gemma/Ollama request failed: {exc}") from exc
    except TimeoutError as exc:
        raise TriageError("Gemma/Ollama request timed out") from exc
    except json.JSONDecodeError as exc:
        raise TriageError(f"Ollama returned non-JSON API response: {exc}") from exc

    model_response = body.get("response")
    if not isinstance(model_response, str) or not model_response.strip():
        raise TriageError(f"Ollama response did not include model text: {body}")
    return model_response


def strip_code_fence(text: str) -> str:
    stripped = text.strip()
    if not stripped.startswith("```"):
        return stripped

    lines = stripped.splitlines()
    if lines and lines[0].startswith("```"):
        lines = lines[1:]
    if lines and lines[-1].strip() == "```":
        lines = lines[:-1]
    return "\n".join(lines).strip()


def extract_json_object(text: str) -> dict[str, Any]:
    stripped = strip_code_fence(text)
    try:
        loaded = json.loads(stripped)
        if isinstance(loaded, dict):
            return loaded
    except json.JSONDecodeError:
        pass

    start = stripped.find("{")
    if start < 0:
        raise TriageError("Model response did not contain a JSON object")

    depth = 0
    in_string = False
    escaped = False
    for pos in range(start, len(stripped)):
        char = stripped[pos]
        if in_string:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_string = False
            continue

        if char == '"':
            in_string = True
        elif char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                snippet = stripped[start : pos + 1]
                try:
                    loaded = json.loads(snippet)
                except json.JSONDecodeError as exc:
                    raise TriageError(f"Model JSON object was malformed: {exc}") from exc
                if not isinstance(loaded, dict):
                    raise TriageError("Model JSON was not an object")
                return loaded

    raise TriageError("Model JSON object was not closed")


def normalize_severity(value: Any) -> str:
    text = str(value or "").strip().upper()
    if text == "WARN":
        return "WARNING"
    if text in SEVERITIES:
        return text
    for severity in ("FATAL", "CRITICAL", "ERROR", "WARNING", "INFO"):
        if severity in text:
            return severity
    return "UNKNOWN"


def normalize_timestamp_value(value: Any) -> str:
    text = str(value or "").strip()
    hdfs_match = re.match(r"^(\d{6})\s+(\d{6})(?:\s+\d+)?$", text)
    if hdfs_match:
        try:
            return datetime.strptime(
                hdfs_match.group(1) + hdfs_match.group(2),
                "%y%m%d%H%M%S",
            ).strftime("%Y-%m-%dT%H:%M:%S")
        except ValueError:
            return text
    return text


def validate_event(raw: dict[str, Any]) -> dict[str, str]:
    missing = [key for key in REQUIRED_KEYS if key not in raw]
    if missing:
        raise TriageError(f"Model JSON missing required keys: {', '.join(missing)}")

    event = {
        "service_name": str(raw["service_name"]).strip(),
        "timestamp": normalize_timestamp_value(raw["timestamp"]),
        "error_severity": normalize_severity(raw["error_severity"]),
        "suggested_remediation": str(raw["suggested_remediation"]).strip(),
    }

    empty = [key for key, value in event.items() if not value]
    if empty:
        raise TriageError(f"Model JSON had empty values: {', '.join(empty)}")

    return event


def repair_with_model(
    *,
    bad_response: str,
    validation_error: str,
    host: str,
    model: str,
    timeout: float,
    num_ctx: int,
    num_predict: int,
    use_schema: bool,
) -> dict[str, str]:
    repair_prompt = f"""Your previous response failed validation:
{validation_error}

Convert the response below into exactly one valid JSON object with only these
keys: service_name, timestamp, error_severity, suggested_remediation.
Keep suggested_remediation under 22 words.
The first character must be {{ and the final character must be }}.

Previous response:
{bad_response}
"""
    repaired = call_ollama(
        host=host,
        model=model,
        system_prompt=SYSTEM_PROMPT,
        user_prompt=repair_prompt,
        timeout=timeout,
        num_ctx=num_ctx,
        num_predict=num_predict,
        use_schema=use_schema,
    )
    return validate_event(extract_json_object(repaired))


def focused_retry_with_model(
    *,
    candidates: list[Candidate],
    host: str,
    model: str,
    timeout: float,
    num_ctx: int,
    num_predict: int,
    use_schema: bool,
) -> dict[str, str]:
    best = max(candidates, key=lambda candidate: candidate.score)
    hints = heuristic_event([best])
    retry_prompt = f"""The previous broad pass failed JSON validation.

Use only this offending log event and return one complete JSON object.

Offending line number: {best.line_number}
Offending line:
{best.focus_line}

Nearby context:
{best.context}

Parsed hints:
service_name={hints["service_name"]}
timestamp={hints["timestamp"]}
error_severity={hints["error_severity"]}

Return minified JSON only. Keep suggested_remediation under 22 words.
The first character must be {{ and the final character must be }}.
"""
    response = call_ollama(
        host=host,
        model=model,
        system_prompt=SYSTEM_PROMPT,
        user_prompt=retry_prompt,
        timeout=timeout,
        num_ctx=num_ctx,
        num_predict=num_predict,
        use_schema=use_schema,
    )
    return validate_event(extract_json_object(response))


def parse_timestamp(line: str) -> str:
    iso_match = ISO_TS.search(line)
    if iso_match:
        return iso_match.group(0)

    hdfs_match = HDFS_LINE.match(line)
    if hdfs_match:
        raw = hdfs_match.group("date") + hdfs_match.group("time")
        try:
            return datetime.strptime(raw, "%y%m%d%H%M%S").strftime("%Y-%m-%dT%H:%M:%S")
        except ValueError:
            return f"{hdfs_match.group('date')} {hdfs_match.group('time')}"

    return "UNKNOWN"


def parse_service(line: str) -> str:
    hdfs_match = HDFS_LINE.match(line)
    if hdfs_match:
        return hdfs_match.group("service")

    colon_match = re.search(r"\b([A-Za-z0-9_.-]+)(?:\[\d+\])?:", line)
    if colon_match:
        return colon_match.group(1)

    return "unknown_service"


def parse_severity(line: str) -> str:
    hdfs_match = HDFS_LINE.match(line)
    if hdfs_match:
        return normalize_severity(hdfs_match.group("severity"))

    lower = line.lower()
    if re.search(r"\b(fatal|panic|segfault|core dumped)\b", lower):
        return "FATAL"
    if re.search(r"\b(critical|crit|emerg|alert)\b", lower):
        return "CRITICAL"
    if re.search(r"\b(error|exception|failed|failure|denied|unauthorized|refused)\b", lower):
        return "ERROR"
    if re.search(r"\b(warn|warning|timeout|timed out|unreachable)\b", lower):
        return "WARNING"
    return "UNKNOWN"


def fallback_remediation(line: str) -> str:
    lower = line.lower()
    if "got exception while serving" in lower and "blk_" in lower:
        return (
            "Check the DataNode network path and disk health for the affected block, "
            "then rerun HDFS block replication or repair if the warning repeats."
        )
    if "timeout" in lower or "timed out" in lower:
        return (
            "Check upstream dependency latency and network reachability, then increase "
            "timeouts only after confirming the dependency is healthy."
        )
    if "segfault" in lower or "core dumped" in lower:
        return (
            "Collect the core dump and recent deployment diff, then roll back or patch "
            "the crashing binary before restarting the service."
        )
    if "denied" in lower or "unauthorized" in lower or "refused" in lower:
        return (
            "Verify credentials, access policy, and recent permission changes for the "
            "service emitting the denial."
        )
    return (
        "Inspect the emitting service around this timestamp, correlate with recent "
        "deployments or dependency failures, and restart only after the root cause is known."
    )


def heuristic_event(candidates: list[Candidate]) -> dict[str, str]:
    best = max(candidates, key=lambda candidate: candidate.score)
    line = best.focus_line
    return {
        "service_name": parse_service(line),
        "timestamp": parse_timestamp(line),
        "error_severity": parse_severity(line),
        "suggested_remediation": fallback_remediation(line),
    }


def hdfs_warning_error_events(
    text: str,
    *,
    include_source: bool = False,
) -> list[dict[str, str | int]]:
    events: list[dict[str, str | int]] = []
    for line_number, line in enumerate(text.splitlines(), start=1):
        match = HDFS_LINE.match(line)
        if not match:
            continue

        severity = normalize_severity(match.group("severity"))
        if severity not in REPORTABLE_SEVERITIES:
            continue

        event: dict[str, str | int] = validate_event(
            {
                "service_name": match.group("service"),
                "timestamp": parse_timestamp(line),
                "error_severity": severity,
                "suggested_remediation": fallback_remediation(line),
            }
        )
        if include_source:
            event["source_line_number"] = line_number
            event["raw_log_line"] = line
        events.append(event)
    return events


def read_input(path_arg: str | None) -> str:
    if not path_arg or path_arg == "-":
        return sys.stdin.read()
    return Path(path_arg).read_text(encoding="utf-8", errors="replace")


def write_output(json_string: str, output_path: str | None) -> None:
    if output_path:
        Path(output_path).write_text(json_string + "\n", encoding="utf-8")
    print(json_string)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Convert raw production logs into one validated triage JSON object."
    )
    parser.add_argument("input", nargs="?", help="Path to raw log file. Use '-' or omit for stdin.")
    parser.add_argument("-o", "--output", help="Optional path to write the JSON result.")
    parser.add_argument("--model", default=os.getenv("GEMMA_MODEL", "gemma2:2b"))
    parser.add_argument("--ollama-host", default=os.getenv("OLLAMA_HOST", "http://127.0.0.1:11434"))
    parser.add_argument("--timeout", type=float, default=60.0)
    parser.add_argument("--num-ctx", type=int, default=4096)
    parser.add_argument("--num-predict", type=int, default=192)
    parser.add_argument("--max-candidates", type=int, default=3)
    parser.add_argument("--max-prompt-chars", type=int, default=2500)
    parser.add_argument(
        "--use-json-schema",
        action="store_true",
        help="Ask newer Ollama versions to enforce a JSON schema. Slower on small local models.",
    )
    parser.add_argument(
        "--strict-llm",
        action="store_true",
        help="Exit non-zero instead of using the deterministic fallback when Gemma is unavailable.",
    )
    parser.add_argument(
        "--no-llm",
        action="store_true",
        help="Skip Gemma and exercise only the deterministic fallback/JSON validation path.",
    )
    parser.add_argument(
        "--all-events",
        action="store_true",
        help="Return a JSON array of every HDFS WARNING/ERROR/CRITICAL/FATAL line.",
    )
    parser.add_argument(
        "--include-source",
        action="store_true",
        help="With --all-events, include source_line_number and raw_log_line for each event.",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    log_text = read_input(args.input)

    if args.all_events:
        events = hdfs_warning_error_events(log_text, include_source=args.include_source)
        json_string = json.dumps(events, ensure_ascii=False, separators=(",", ":"))
        write_output(json_string, args.output)
        return 0

    candidates = collect_candidates(log_text, max_candidates=args.max_candidates)

    event: dict[str, str] | None = None
    llm_error: str | None = None

    if not args.no_llm:
        prompt = build_prompt(candidates, max_prompt_chars=args.max_prompt_chars)
        try:
            raw_response = call_ollama(
                host=args.ollama_host,
                model=args.model,
                system_prompt=SYSTEM_PROMPT,
                user_prompt=prompt,
                timeout=args.timeout,
                num_ctx=args.num_ctx,
                num_predict=args.num_predict,
                use_schema=args.use_json_schema,
            )
            event = validate_event(extract_json_object(raw_response))
        except TriageError as exc:
            llm_error = str(exc)
            try:
                event = focused_retry_with_model(
                    candidates=candidates,
                    host=args.ollama_host,
                    model=args.model,
                    timeout=args.timeout,
                    num_ctx=args.num_ctx,
                    num_predict=args.num_predict,
                    use_schema=args.use_json_schema,
                )
                llm_error = None
            except TriageError as retry_exc:
                try:
                    event = repair_with_model(
                        bad_response=raw_response if "raw_response" in locals() else "",
                        validation_error=llm_error,
                        host=args.ollama_host,
                        model=args.model,
                        timeout=args.timeout,
                        num_ctx=args.num_ctx,
                        num_predict=args.num_predict,
                        use_schema=args.use_json_schema,
                    )
                    llm_error = None
                except TriageError as repair_exc:
                    llm_error = (
                        f"{llm_error}; focused retry failed: {retry_exc}; "
                        f"repair retry failed: {repair_exc}"
                    )
                    event = None

    if event is None:
        if args.strict_llm:
            print(llm_error or "Gemma did not produce a valid event", file=sys.stderr)
            return 2
        if llm_error:
            print(f"warning: {llm_error}; using deterministic fallback", file=sys.stderr)
        event = heuristic_event(candidates)

    json_string = json.dumps(event, ensure_ascii=False, separators=(",", ":"))
    write_output(json_string, args.output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
