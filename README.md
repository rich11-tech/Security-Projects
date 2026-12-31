# AI Security Projects

These are my three small, runnable projects where machine learning meets
security. Each folder has its own README, requirements and tests, so you can run
each project separately.

| # | Project | Skills shown | Framework link |
|---|---------|--------------|----------------|
| 1 | [Log anomaly detector](01-log-anomaly-detector) | Feature engineering, unsupervised ML, baselines vs ML vs hybrid, evaluation | MITRE ATT&CK T1110, T1078 |
| 2 | [Prompt injection lab](02-prompt-injection-lab) | LLM application security, defence in depth, attack/defence evaluation | OWASP Top 10 for LLM Apps |
| 3 | [Phishing URL classifier](03-phishing-url-classifier) | Supervised ML, leakage-aware splitting, error analysis | MITRE ATT&CK T1566 |

## Quick start
You need Python 3.10 or newer.

```bash
cd 01-log-anomaly-detector      # or 02-..., 03-...
python -m venv .venv && source .venv/bin/activate    # Windows: .venv\Scripts\activate
pip install -r requirements.txt
pytest -q
```

Then follow the "Run it" section in each README.

## Honest status
- In projects 1 and 3 I use **synthetic data** so they run straight away. I say
  so in their READMEs and explain how to use real data.
- In project 2 I use a **simulated model** on purpose. There is an optional
  backend for a real model, but I have not run it against the live API.
- All tests pass at the time of writing. The exact results are in each README.

*Built with AI assistance. I tested it, extended it and can explain how it works.*
