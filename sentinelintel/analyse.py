from .db import now
from .attack import TECHNIQUES

def enrich(c):
    rows=c.execute("SELECT id,indicator_type FROM indicators").fetchall()
    for r in rows:
        n=c.execute("SELECT COUNT(*) FROM evidence WHERE indicator_id=?",(r["id"],)).fetchone()[0]
        c.execute("UPDATE indicators SET description=CASE WHEN description='' THEN ? ELSE description END WHERE id=?",
                  (f"Normalised {r['indicator_type']} indicator; {n} evidence record(s).",r["id"]))
    c.commit(); return len(rows)

def correlate(c):
    c.execute("DELETE FROM relationships")
    rows=c.execute("SELECT id,tags,related_cve FROM indicators ORDER BY id").fetchall()
    count=0
    for i,a in enumerate(rows):
        ta={x for x in (a["tags"] or "").split(";") if x}
        for b in rows[i+1:]:
            tb={x for x in (b["tags"] or "").split(";") if x}
            common=(ta & tb) - {"sample", "kev"}
            if common:
                c.execute("INSERT OR IGNORE INTO relationships(left_id,right_id,rel_type,rationale) VALUES(?,?,?,?)",
                          (a["id"],b["id"],"shared_tag_candidate","Shared curated tags: "+", ".join(sorted(common))))
                count+=1
    c.commit(); return count

def map_attack(c):
    c.execute("DELETE FROM techniques"); n=0
    for row in c.execute("SELECT id,tags FROM indicators").fetchall():
        for tag in (row["tags"] or "").split(";"):
            for tid,name,why in TECHNIQUES.get(tag,[]):
                c.execute("INSERT OR IGNORE INTO techniques(indicator_id,technique_id,technique_name,rationale) VALUES(?,?,?,?)",
                          (row["id"],tid,name,why)); n+=1
    c.commit(); return n

def score(c):
    result={}
    for r in c.execute("SELECT id,value,related_cve FROM indicators"):
        sources=c.execute("SELECT COUNT(DISTINCT source_id) FROM evidence WHERE indicator_id=?",(r["id"],)).fetchone()[0]
        mapped=c.execute("SELECT COUNT(*) FROM techniques WHERE indicator_id=?",(r["id"],)).fetchone()[0]>0
        value=min(100,20+min(max(sources-1,0)*15,30)+(15 if r["related_cve"] else 0)+(10 if mapped else 0))
        result[r["value"]]={"score":value,"band":"HIGH" if value>=70 else "MEDIUM" if value>=40 else "LOW",
                            "source_count":sources,"attack_mapping":mapped,
                            "caveat":"Heuristic evidence strength, not probability or attribution confidence."}
    return result

def run(c):
    a=enrich(c); b=correlate(c); d=map_attack(c); scores=score(c)
    c.execute("INSERT INTO analysis_runs(run_at,indicator_count,relationship_count) VALUES(?,?,?)",(now(),len(scores),b)); c.commit()
    return {"indicators_enriched":a,"candidate_relationships":b,"attack_mappings":d,"scores":scores}
