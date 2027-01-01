# LLM labels

Without an LLM, the Markdown report shows no labels, and every finding in the JSON and SARIF reports has the label `needs_review`. Add one and it labels each finding `confirmed`, `likely_fp` or `needs_review`. It never changes severity.

```
sentihelx scan <url> --llm claude
sentihelx scan <url> --llm ollama:llama3.1:8b
```

The model sees the redacted evidence of each finding, which comes from the target: the request, the response status and headers, and no response body. The presets run the model in text-only mode with no tools. `--llm claude` sends that evidence to Claude through the Claude Code CLI; `ollama` keeps it on your machine.

The flags, the time limit and what happens when the model fails are in [cli.md](cli.md#llm-triage).

## How often the LLM label is right

Measured on 2026-12-19 with `sentihelx eval --llm claude --expected eval/holdout.toml` (Claude Code CLI 2.1.351, its default model, one run). The holdout is [`eval/holdout.toml`](../eval/holdout.toml): 20 synthetic findings with the shapes the checks print, labeled by hand, 10 `confirmed` and 10 `likely_fp`. Positive class: `confirmed`. A `needs_review` counts as not confirmed. Prompt SHA-256 `9d10ef0c47bf0853ec59ab87274e3b59ff8d0da1795d12456e06e260f427873b`.

| | Precision | 95% CI | Recall | 95% CI |
|---|---|---|---|---|
| LLM triage | 0.78 (7/9) | 0.40 to 0.97 | 0.70 (7/10) | 0.35 to 0.93 |
| Baseline: every `VULNERABLE` is confirmed | 0.67 (8/12) | 0.35 to 0.90 | 0.80 (8/10) | 0.44 to 0.97 |

Intervals are Clopper-Pearson. With 20 cases they overlap almost entirely, so this does not show that the LLM beats the baseline. Read it as: the LLM drops some false positives (2 kept, against 4 for the baseline) and misses about as many real issues. It left 1 finding as `needs_review`. The holdout is built so the baseline is wrong on 6 of 20; it is not a sample of real scans. A model or prompt change can move every figure, so compare only runs with the same prompt hash.

The checks have changed since that run: 0.6.0 and 0.6.1 rewrote part of the text that tells the model what each check looks for, and the run was not repeated. These figures describe the version of that date, not the current one.
