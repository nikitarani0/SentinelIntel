import json
from pathlib import Path
from .analyse import score
def build(c):
    indicators=[dict(x) for x in c.execute("SELECT * FROM indicators ORDER BY indicator_type,value")]
    evidence=[dict(x) for x in c.execute("SELECT i.value,s.name,e.source_url,e.observed_at FROM evidence e JOIN indicators i ON i.id=e.indicator_id JOIN sources s ON s.id=e.source_id ORDER BY i.value")]
    rel=[dict(x) for x in c.execute("SELECT a.value left_value,b.value right_value,r.rel_type,r.rationale FROM relationships r JOIN indicators a ON a.id=r.left_id JOIN indicators b ON b.id=r.right_id")]
    tech=[dict(x) for x in c.execute("SELECT i.value,t.technique_id,t.technique_name,t.rationale FROM techniques t JOIN indicators i ON i.id=t.indicator_id")]
    return {"title":"SentinelIntel CTI Assessment","summary":{"indicators":len(indicators),"evidence":len(evidence),"candidate_relationships":len(rel),"attack_mappings":len(tech)},
            "indicators":indicators,"evidence":evidence,"candidate_relationships":rel,"attack_mappings":tech,"evidence_strength":score(c),
            "caveats":["Synthetic sample indicators are not real threat observations.","Correlations are candidates, not proof of common control or actor identity.","ATT&CK mappings are curated hypotheses.","Scores are heuristic evidence-strength indicators, not probabilities."]}
def markdown(r):
    L=["# "+r["title"],"","## Executive summary"]
    L += [f"- {k.replace('_',' ').title()}: {v}" for k,v in r["summary"].items()]
    L += ["","## Indicator register","","| Indicator | Type | Tags |","|---|---|---|"]
    L += [f"| `{x['value']}` | {x['indicator_type']} | {x['tags']} |" for x in r["indicators"]]
    L += ["","## Candidate correlations"]
    L += [f"- `{x['left_value']}` ↔ `{x['right_value']}` — {x['rel_type']}: {x['rationale']}" for x in r["candidate_relationships"]] or ["- None identified."]
    L += ["","## MITRE ATT&CK mappings"]
    L += [f"- **{x['technique_id']} — {x['technique_name']}** for `{x['value']}`. {x['rationale']}" for x in r["attack_mappings"]]
    L += ["","## Evidence provenance"]
    L += [f"- `{x['value']}` — {x['name']} — {x['source_url']} — {x['observed_at']}" for x in r["evidence"]]
    L += ["","## Evidence strength"]
    L += [f"- `{k}`: {v['score']}/100 ({v['band']}). {v['caveat']}" for k,v in r["evidence_strength"].items()]
    L += ["","## Caveats"]+["- "+x for x in r["caveats"]]
    L += ["","## Defensive recommendations","- Prioritise KEV-listed vulnerabilities for asset inventory and patch validation.",
          "- Validate indicators against authorised endpoint, DNS and network telemetry.",
          "- Preserve timestamps and source provenance when sharing intelligence.",
          "- Require analyst review before attributing activity to an actor or campaign."]
    return "\n".join(L)
def write(c, md_path, json_path=None):
    r=build(c); p=Path(md_path); p.parent.mkdir(parents=True,exist_ok=True); p.write_text(markdown(r),encoding="utf-8")
    if json_path:
        q=Path(json_path); q.parent.mkdir(parents=True,exist_ok=True); q.write_text(json.dumps(r,indent=2),encoding="utf-8")
    return r
