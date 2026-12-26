# Ten-Day Build Plan

Run tests every day. Commit working code daily.

## Day 1 — Setup and data contract
Create venv, install requirements, configure `.env`, initialise DB.
```bash
pip install -r requirements.txt
cp .env.example .env
python -m sentinelintel.cli init-db
python -m sentinelintel.cli status
python -m pytest -q
```
Expected: database initialised; all tables empty; tests green.

## Day 2 — Evidence store
Run sample ingestion twice.
```bash
python -m sentinelintel.cli ingest-samples
python -m sentinelintel.cli status
```
Expected: 6 unique indicators; second ingestion does not increase unique indicator count. Source/evidence rows preserve provenance.

## Day 3 — Normalisation
Study `normalize.py`; run `python -m pytest -q tests/test_normalize.py`.
Expected: domains lowercased, CVEs uppercased, hashes lowercased, invalid values rejected.

## Day 4 — Public feed connectors
```bash
python -m sentinelintel.cli ingest-cisa
python -m sentinelintel.cli ingest-urlhaus
```
Expected: a processed count if online/API access works. If offline, a clear error; sample mode continues to work. Do not open malware URLs.

## Day 5 — Enrichment
Run `python -m sentinelintel.cli analyse`. Expected: indicators enriched with evidence metadata and tags; no duplicate indicator records.

## Day 6 — Correlation
Inspect `relationships` through `/campaigns` or SQLite. Expected: shared-tag candidate relationships include a rationale. They are not actor attribution.

## Day 7 — ATT&CK and scoring
Inspect `techniques` and score output from `analyse`. Expected: technique IDs/names and a 0–100 explainable evidence-strength score with caveat.

## Day 8 — Reporting
```bash
python -m sentinelintel.cli report --out reports/demo.md
python -m sentinelintel.cli export-json --out reports/demo.json
```
Expected: Markdown and JSON reports include indicators, evidence provenance, candidate relationships, ATT&CK mappings and caveats.

## Day 9 — API
```bash
uvicorn sentinelintel.api:app --reload
curl http://127.0.0.1:8000/health
curl http://127.0.0.1:8000/indicators
curl -X POST http://127.0.0.1:8000/analyse
```
Expected health: `{"status":"ok","service":"SentinelIntel"}`. Open `/docs` for interactive API.

## Day 10 — Release
```bash
rm -f data/sentinelintel.db
python -m sentinelintel.cli init-db
python -m sentinelintel.cli ingest-samples
python -m sentinelintel.cli analyse
python -m sentinelintel.cli report --out reports/final.md
python -m pytest -q
```
Expected: clean reproducible build and final report. Add screenshots, README review, GitHub release tag.

Daily commit:
```bash
git add .
git commit -m "day-N: describe completed milestone"
```
Never commit `.env`, API keys, private/customer data or unlicensed datasets.
