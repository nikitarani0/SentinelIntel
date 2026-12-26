# Five-minute demonstration

1. **Problem (35 sec):** CTI is fragmented. SentinelIntel turns public indicators into traceable, analyst-reviewable intelligence.
2. **Architecture (40 sec):** explain adapters → normalisation → SQLite evidence → enrichment → correlation → ATT&CK → report.
3. **Ingestion (45 sec):** run `python -m sentinelintel.cli ingest-samples`; explain these records are synthetic, for repeatable tests.
4. **Analysis (60 sec):** run `python -m sentinelintel.cli analyse`; show candidate correlations and why shared tags do not prove common actor.
5. **Report (60 sec):** generate `reports/demo.md`; show provenance, technique rationale, evidence score and caveats.
6. **API (45 sec):** start Uvicorn, open `/docs`, call `/health`, `/indicators`, `/reports/latest`.
7. **Close (15 sec):** next research tracks: ransomware ecosystem, public infostealer reporting, KEV-driven enterprise compromise.

Suggested closing: "SentinelIntel is an analyst-assistance pipeline. It preserves where intelligence came from, explains how records were correlated, and makes uncertainty visible rather than pretending to provide automatic attribution."
