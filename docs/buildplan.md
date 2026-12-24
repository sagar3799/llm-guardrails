# Design notes

- **Local models only.** The guardrail makes no LLM API call, so it does not depend on the
  kind of system it is checking.
- **Two signals for injection.** A pretrained classifier plus regex patterns for well-known
  jailbreak phrases.
- **Detection is separate from policy.** Detectors report category and severity; a YAML
  policy decides the action.
- **Strictest action wins.** BLOCK > ANONYMIZE > WARN > ALLOW.
- **Secrets are always blocked.** They are matched by regex.
- **Streaming uses an overlapping window**, so a match that crosses two chunks can be seen.

## Known limits

- The injection classifier flags some harmless requests.
- The toxicity classifier misses subtle harassment.
- The test sets are small and hand-written.
