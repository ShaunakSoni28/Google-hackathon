# LLM Log Triage Pipeline

Turns raw HDFS server logs into a validated JSON incident report using a local Gemma model through Ollama. If the model fails or returns bad JSON, the pipeline retries, and finally falls back to deterministic parsing, so it always produces valid output.

Built for Track 2 (Raw Log Triage) of a Google hackathon.

## Problem

Production logs are thousands of lines of routine noise with a few lines that matter. Asking an LLM to read the whole file is slow and unreliable, and small local models often return malformed JSON. A downstream system (a webhook, a pager) needs output it can parse every single time.

## How it works

```
raw logs (file or stdin)
   │
   ▼
1. Score every line
   keyword weights (fatal > critical > error > failed > timeout > corrupt > warn)
   + log level bonus, − penalty for benign noise (heartbeat, started, received block…)
   │
   ▼
2. Keep the top candidate lines, each with 2 lines of context on either side
   (deduplicated; falls back to the last 80 lines if nothing scores)
   │
   ▼
3. Send only those windows to Gemma (temperature 0, JSON mode)
   │
   ▼
4. Validate: all 4 keys present, no empty values,
   severity normalized (WARN → WARNING), HDFS timestamps → ISO 8601
   │
   ├─ valid → output
   └─ invalid → focused retry on the single highest-scoring line
                  └─ invalid → ask the model to repair its first answer
                                 └─ invalid → deterministic fallback
                                              (or exit code 2 with --strict-llm)
   │
   ▼
5. Serialize with json.dumps → stdout and optional file
```

The deterministic fallback parses the service, timestamp, and severity straight from the log line with regular expressions and picks a remediation from a few rule-based templates (block errors, timeouts, crashes, permission denials).

## Output contract

```json
{
  "service_name": "string",
  "timestamp": "string",
  "error_severity": "INFO | WARNING | ERROR | CRITICAL | FATAL | UNKNOWN",
  "suggested_remediation": "string"
}
```

Example:

```json
{"service_name":"dfs.DataNode$DataXceiver","timestamp":"2008-11-09T21:40:43","error_severity":"WARNING","suggested_remediation":"Investigate the exception and restart affected nodes."}
```

## Setup

Requires Python 3.9+ (standard library only) and Ollama.

```bash
ollama pull gemma2:2b
ollama serve            # or: brew services start ollama
ollama run gemma2:2b "Reply with the word ready."
```

## Run

```bash
# One incident, using Gemma
python3 log_triage.py sample_production_logs.txt -o triage_event.json

# Fail instead of falling back if Gemma is unavailable
python3 log_triage.py sample_production_logs.txt --strict-llm

# No Ollama: deterministic path only
python3 log_triage.py sample_production_logs.txt --no-llm

# Every WARNING/ERROR/CRITICAL/FATAL line as a JSON array
python3 log_triage.py sample_production_logs.txt --all-events -o all_triage_events.json

# Same, with source line number and raw line for each event
python3 log_triage.py sample_production_logs.txt --all-events --include-source

# From stdin
cat sample_production_logs.txt | python3 log_triage.py -
```

## Options

| Flag | Default | Purpose |
|---|---|---|
| `-o, --output` | none | Also write the JSON to a file |
| `--model` | `gemma2:2b` (or `GEMMA_MODEL`) | Ollama model name |
| `--ollama-host` | `http://127.0.0.1:11434` (or `OLLAMA_HOST`) | Ollama server |
| `--timeout` | 60 | Seconds per model call |
| `--num-ctx` | 4096 | Model context window |
| `--num-predict` | 192 | Max tokens generated |
| `--max-candidates` | 3 | Candidate windows sent to the model |
| `--max-prompt-chars` | 2500 | Prompt is truncated past this |
| `--use-json-schema` | off | Ask Ollama to enforce the JSON schema (newer versions; falls back to plain JSON mode if rejected) |
| `--strict-llm` | off | Exit with code 2 instead of using the fallback |
| `--no-llm` | off | Skip the model entirely |
| `--all-events` | off | Return every warning/error line instead of one incident |
| `--include-source` | off | With `--all-events`, add line number and raw line |

## Files

| File | Contents |
|---|---|
| `log_triage.py` | The whole pipeline, single file |
| `sample_production_logs.txt` | Raw HDFS logs from the public Loghub HDFS sample |
| `sample_hdfs_logs.txt` | Same sample, explicit dataset name |
| `triage_event.json` | Example single-incident output |
| `all_triage_events.json` | Example `--all-events` output |
| `tests/` | Standard-library unit tests |

## Test

```bash
python3 -m unittest discover -s tests
```

## Design choices

- **Filter before the LLM.** Scoring lines first keeps the prompt small enough for a 2B model and keeps the model's attention on likely incidents.
- **Never trust raw model output.** Every response goes through extraction (strips code fences, finds the first balanced JSON object), validation, and normalization before it's emitted.
- **Fail safe, or fail loudly, by choice.** The default always returns valid JSON; `--strict-llm` makes a missing model a visible failure for judging or CI.
- **Temperature 0.** Same input, same output, which makes debugging possible.

## Limitations

- Line parsing is written for the HDFS log format. Other formats fall back to looser regexes.
- Keyword weights were set by hand, not learned or tuned on labeled incidents.
- `--all-events` uses the rule-based remediation templates, not the model.
- No evaluation yet of how often Gemma picks the incident a human would pick.
