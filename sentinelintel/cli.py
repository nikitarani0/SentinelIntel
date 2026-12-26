import typer
from rich import print
from .db import connect,counts
from .ingest import ingest_samples,ingest_cisa,ingest_urlhaus
from .analyse import run
from .report import write
app=typer.Typer(help="SentinelIntel CTI platform")
@app.command("init-db")
def init_db():
 c=connect(); c.close(); print("[green]Database initialised[/green]")
@app.command()
def status():
 c=connect(); print(counts(c)); c.close()
@app.command("ingest-samples")
def samples():
 c=connect(); n=ingest_samples(c); print(f"Sample indicators processed: {n}"); c.close()
@app.command("ingest-cisa")
def cisa():
 c=connect()
 try: print(f"CISA KEV records processed: {ingest_cisa(c)}")
 except Exception as e: print(f"[red]CISA ingestion failed: {e}[/red]"); raise typer.Exit(1)
 finally: c.close()
@app.command("ingest-urlhaus")
def urlhaus():
 c=connect()
 try: print(f"URLhaus records processed: {ingest_urlhaus(c)}")
 except Exception as e: print(f"[red]URLhaus ingestion failed: {e}[/red]"); raise typer.Exit(1)
 finally: c.close()
@app.command()
def analyse():
 c=connect(); r=run(c); print({k:v for k,v in r.items() if k!="scores"}); c.close()
@app.command()
def report(out:str=typer.Option("reports/latest.md","--out")):
 c=connect(); r=write(c,out); print(f"Report written: {out}"); print(r["summary"]); c.close()
@app.command("export-json")
def export_json(out:str=typer.Option("reports/latest.json","--out")):
 c=connect(); md=out.rsplit(".",1)[0]+".md"; write(c,md,out); print(f"JSON report written: {out}"); c.close()
if __name__=="__main__": app()
