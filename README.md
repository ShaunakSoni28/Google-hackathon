# Track 2: Raw Log Triage Pipeline

This folder contains a ready-to-run HDFS Log-to-JSON starter for students.

## Files

- `sample_production_logs.txt`: raw HDFS logs from the public Loghub HDFS sample.
- `sample_hdfs_logs.txt`: the same HDFS-only sample with an explicit dataset name.
- `log_triage.py`: a single-file Python utility that reads HDFS logs, calls Gemma through Ollama, validates the response, and prints webhook-ready JSON.

## Setup

Install and start Ollama, then pull Gemma:

```bash
ollama pull gemma2:2b
brew services start ollama
```

In another terminal, validate that Gemma responds:

```bash
ollama run gemma2:2b "Reply with the word ready."
```

## Run

From this folder:

```bash
python3 log_triage.py sample_production_logs.txt -o triage_event.json
```

Expected shape:

```json
{"service_name":"dfs.DataNode$DataXceiver","timestamp":"2008-11-09T21:40:43","error_severity":"WARNING","suggested_remediation":"Investigate the exception and restart affected nodes."}
```

For final judging, force the script to fail if Gemma/Ollama is unavailable:

```bash
python3 log_triage.py sample_production_logs.txt --strict-llm
```

If `brew services start ollama` is unavailable, use `ollama serve` instead and leave that terminal open.

## Return All HDFS Warnings/Errors

The original challenge asks for one precise incident JSON object. If you want every HDFS warning/error/fatal event instead, use bulk mode:

```bash
python3 log_triage.py sample_production_logs.txt --all-events -o all_triage_events.json
```

To include the original line number and raw log line for each event:

```bash
python3 log_triage.py sample_production_logs.txt --all-events --include-source -o all_triage_events.json
```

For dry-run development on a machine without Ollama:

```bash
python3 log_triage.py sample_production_logs.txt --no-llm
```

## Test

Run the included standard-library tests:

```bash
python3 -m unittest discover -s tests
```

## Pipeline

1. Read raw HDFS logs from a file or stdin.
2. Score and extract suspicious candidate windows.
3. Send only those windows to Gemma so the prompt stays compact.
4. Require Gemma to return only the four-field JSON object.
5. Parse, repair once if needed, normalize severity, and serialize with Python's `json.dumps`.

The JSON contract is:

```json
{
  "service_name": "string",
  "timestamp": "string",
  "error_severity": "INFO | WARNING | ERROR | CRITICAL | FATAL | UNKNOWN",
  "suggested_remediation": "string"
}
```
