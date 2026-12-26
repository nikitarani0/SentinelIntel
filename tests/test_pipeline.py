from sentinelintel.ingest import ingest_samples
from sentinelintel.db import counts
from sentinelintel.analyse import run
from sentinelintel.report import build,markdown
def test_ingest_dedup(db):
 assert ingest_samples(db)==6
 assert counts(db)["indicators"]==6
 ingest_samples(db)
 assert counts(db)["indicators"]==6
def test_analysis(db):
 ingest_samples(db); r=run(db)
 assert r["indicators_enriched"]==6
 assert r["candidate_relationships"]>=1
 assert r["attack_mappings"]>=1
 assert len(r["scores"])==6
 assert all(0<=x["score"]<=100 for x in r["scores"].values())
def test_report(db):
 ingest_samples(db); run(db); r=build(db); m=markdown(r)
 assert r["summary"]["indicators"]==6
 assert "Evidence provenance" in m
 assert "not probabilities" in m
