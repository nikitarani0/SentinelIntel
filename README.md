# SentinelIntel
Cyber Threat Intelligence & Research Platform

SentinelIntel ingests public CTI feeds and local sample bundles, normalises indicators, preserves source provenance, enriches and correlates evidence, maps curated behaviours to MITRE ATT&CK, and generates Markdown/JSON reports.

## Architecture
```text
CISA KEV / URLhaus / local samples
             |
       Source adapters
             |
    Normalisation + validation
             |
       SQLite evidence store
             |
   Enrichment + deduplication
             |
    Candidate correlation
             |
 Curated MITRE ATT&CK mapping
             |
 Explainable evidence-strength score
             |
       CLI / FastAPI / Reports
```

## Principles
- Evidence and source provenance are first-class.
- Correlations are leads for analyst review, not actor attribution.
- Scoring is a transparent heuristic, not a probability.
- AI is not required for the MVP; deterministic processing is easier to test and defend.
- Public and authorised sources only. The application never visits malware URLs or exploits targets.

## Stack
Python 3.11+, FastAPI, SQLite, httpx, Pydantic, Typer, pytest.

## Setup
```bash
python -m venv .venv
source .venv/bin/activate       # Windows: .venv\Scripts\Activate.ps1
pip install -r requirements.txt
cp .env.example .env            # Windows: copy .env.example .env
python -m sentinelintel.cli init-db
python -m sentinelintel.cli ingest-samples
python -m sentinelintel.cli analyse
python -m sentinelintel.cli report --out reports/demo.md
python -m pytest -q
```

## Online sources
- CISA KEV JSON catalogue: public exploited-vulnerability catalogue.
- URLhaus recent URL API: public malware URL metadata. URLhaus may require an Auth-Key depending on endpoint/policy; configure `URLHAUS_AUTH_KEY` in `.env`.
- Synthetic sample bundle: offline repeatable test data.

Do not fetch or open malware URLs. Store indicators as data only. Respect feed terms, rate limits and attribution requirements.

## Research tracks
1. Ransomware ecosystem analysis.
2. Infostealer and credential-exposure intelligence using public reporting only; never handle or use stolen credentials.
3. Vulnerability-driven enterprise compromise using KEV and vendor advisories.

## Confidence model
Start at 20 for a valid normalised indicator; add up to 30 for multiple distinct sources, 15 for a KEV/CVE relationship, 10 for a curated ATT&CK mapping; cap at 100. This is evidence strength, not probability. Source independence is not fully modelled, so analyst review is mandatory.

## API
```bash
uvicorn sentinelintel.api:app --reload
```
Open http://127.0.0.1:8000/docs. Endpoints: `/health`, `/status`, `/indicators`, `/campaigns`, `/ingest/samples`, `/analyse`, `/reports/latest`.

See `docs/10_DAY_PLAN.md` and `docs/DEMO_SCRIPT.md`.
