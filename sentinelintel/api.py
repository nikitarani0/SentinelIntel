from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.openapi.docs import get_swagger_ui_html

from .db import connect, counts
from .ingest import ingest_samples
from .analyse import run
from .report import build

import html
import json


# ============================================================
# APPLICATION CONFIGURATION
# ============================================================

app = FastAPI(
    title="SentinelIntel API",
    description="Cyber Threat Intelligence & Research Platform",
    version="0.2.0",
    docs_url=None,
    redoc_url=None
)


# ============================================================
# GLOBAL THEME
# ============================================================

CSS = """
<style>

* {
    margin: 0;
    padding: 0;
    box-sizing: border-box;
}

body {
    background: #080f1c;
    color: #e5edf8;
    font-family: Arial, Helvetica, sans-serif;
    line-height: 1.6;
}

nav {
    background: #111e30;
    border-bottom: 1px solid #253750;
    padding: 20px 5%;
    display: flex;
    justify-content: space-between;
    align-items: center;
    flex-wrap: wrap;
    gap: 18px;
}

.logo {
    color: #40dfbd;
    font-size: 22px;
    font-weight: bold;
    letter-spacing: 3px;
}

nav a {
    color: #a9bbd1;
    text-decoration: none;
    margin: 0 9px;
    font-size: 13px;
}

nav a:hover {
    color: #40dfbd;
}

.container {
    max-width: 1200px;
    margin: 45px auto;
    padding: 0 25px;
}

h1 {
    font-size: 36px;
    margin-bottom: 10px;
}

h2 {
    font-size: 21px;
    margin-bottom: 18px;
}

h3 {
    color: #40dfbd;
    margin-bottom: 12px;
}

.subtitle {
    color: #9eafc5;
    margin-bottom: 30px;
}

.hero {
    padding: 55px 0;
}

.hero h1 {
    font-size: 52px;
    line-height: 1.2;
}

.hero h1 span {
    color: #40dfbd;
}

.eyebrow {
    color: #40dfbd;
    letter-spacing: 3px;
    font-size: 12px;
    margin-bottom: 18px;
}

.description {
    color: #9eafc5;
    max-width: 780px;
    font-size: 16px;
    line-height: 1.9;
    margin-top: 20px;
}

.grid {
    display: grid;
    grid-template-columns:
        repeat(auto-fit, minmax(220px, 1fr));
    gap: 18px;
    margin: 25px 0;
}

.card {
    background: #111e30;
    border: 1px solid #253750;
    border-radius: 12px;
    padding: 24px;
    margin-bottom: 20px;
}

.label {
    color: #9eafc5;
    font-size: 13px;
}

.value {
    color: #40dfbd;
    font-size: 34px;
    font-weight: bold;
    margin-top: 10px;
}

.muted {
    color: #8396ae;
    font-size: 13px;
    margin-top: 8px;
}

.badge {
    display: inline-block;
    background: #153d3a;
    color: #40dfbd;
    padding: 5px 11px;
    border-radius: 20px;
    font-size: 11px;
}

.badge-blue {
    background: #172f50;
    color: #79b9ff;
}

.button {
    display: inline-block;
    background: #40dfbd;
    color: #07151a;
    padding: 12px 19px;
    border-radius: 6px;
    text-decoration: none;
    font-weight: bold;
    font-size: 13px;
    margin: 20px 8px 0 0;
}

.button-secondary {
    background: #14243a;
    color: #e5edf8;
    border: 1px solid #2b405d;
}

.table-wrap {
    overflow-x: auto;
}

table {
    width: 100%;
    border-collapse: collapse;
    min-width: 650px;
}

th, td {
    padding: 15px 12px;
    text-align: left;
    border-bottom: 1px solid #253750;
    font-size: 13px;
}

th {
    color: #40dfbd;
    font-weight: bold;
}

td {
    color: #d3deed;
    word-break: break-word;
}

tr:hover {
    background: #17283d;
}

.notice {
    background: #102d2c;
    border: 1px solid #24665c;
    color: #a8eadb;
    border-radius: 9px;
    padding: 17px;
    margin-top: 20px;
    font-size: 13px;
}

.features {
    display: grid;
    grid-template-columns:
        repeat(auto-fit, minmax(240px, 1fr));
    gap: 18px;
    margin-top: 25px;
}

.feature {
    background: #111e30;
    border: 1px solid #253750;
    border-radius: 12px;
    padding: 22px;
}

.feature p {
    color: #9eafc5;
    font-size: 13px;
}

pre {
    background: #07101d;
    border: 1px solid #253750;
    border-radius: 8px;
    padding: 20px;
    overflow-x: auto;
    color: #40dfbd;
    white-space: pre-wrap;
    word-break: break-word;
}

footer {
    border-top: 1px solid #253750;
    margin-top: 55px;
    padding: 25px;
    text-align: center;
    color: #788ba3;
    font-size: 12px;
}

@media(max-width: 650px) {

    .hero h1 {
        font-size: 36px;
    }

    h1 {
        font-size: 29px;
    }

    nav {
        align-items: flex-start;
        flex-direction: column;
    }

    nav a {
        display: inline-block;
        margin: 5px;
    }

}

</style>
"""


# ============================================================
# SHARED HTML HELPERS
# ============================================================

def esc(value):
    return html.escape(str(value if value is not None else ""))


def themed_page(title, subtitle, content):

    return f"""
    <!DOCTYPE html>
    <html lang="en">

    <head>
        <meta charset="UTF-8">
        <meta name="viewport"
              content="width=device-width, initial-scale=1">

        <title>{esc(title)} | SentinelIntel</title>

        {CSS}
    </head>

    <body>

        <nav>

            <div class="logo">
                SENTINELINTEL
            </div>

            <div>
                <a href="/">Overview</a>
                <a href="/health">Health</a>
                <a href="/status">Statistics</a>
                <a href="/indicators">Indicators</a>
                <a href="/campaigns">Correlations</a>
                <a href="/reports/latest">Reports</a>
                <a href="/docs">API Docs</a>
            </div>

        </nav>

        <main class="container">

            <h1>{esc(title)}</h1>

            <p class="subtitle">
                {esc(subtitle)}
            </p>

            {content}

        </main>

        <footer>
            SentinelIntel · Cyber Threat Intelligence & Research Platform
            <br>
            Evidence first. Intelligence with context.
        </footer>

    </body>
    </html>
    """


def wants_html(request):

    accept = request.headers.get("accept", "")

    return "text/html" in accept


# ============================================================
# WELCOME DASHBOARD
# ============================================================

@app.get("/", response_class=HTMLResponse, include_in_schema=False)
def home():

    content = """

    <section class="hero">

        <div class="eyebrow">
            CYBER THREAT INTELLIGENCE & RESEARCH
        </div>

        <h1>
            Welcome to <span>SentinelIntel.</span>
        </h1>

        <p class="description">

            Turning public threat intelligence into
            structured evidence, meaningful correlations
            and actionable security insights.

            SentinelIntel brings together indicator ingestion,
            enrichment, threat correlation and MITRE ATT&CK
            mapping to support cybersecurity research
            and threat analysis.

        </p>

        <a href="/docs" class="button">
            Explore API Documentation →
        </a>

        <a href="/indicators" class="button button-secondary">
            Explore Indicators
        </a>

    </section>

    <h2>Intelligence Overview</h2>

    <div class="grid" id="stats">

        <div class="card">
            <div class="label">Indicators</div>
            <div class="value">—</div>
        </div>

        <div class="card">
            <div class="label">Evidence Records</div>
            <div class="value">—</div>
        </div>

        <div class="card">
            <div class="label">Relationships</div>
            <div class="value">—</div>
        </div>

        <div class="card">
            <div class="label">Intelligence Sources</div>
            <div class="value">—</div>
        </div>

    </div>

    <h2>Platform Capabilities</h2>

    <div class="features">

        <div class="feature">
            <h3>01. Intelligence Collection</h3>
            <p>
                Collect public threat intelligence from
                structured feeds and sample datasets.
            </p>
        </div>

        <div class="feature">
            <h3>02. IOC Analysis</h3>
            <p>
                Normalise, validate and deduplicate
                domains, IPs, URLs, hashes and CVEs.
            </p>
        </div>

        <div class="feature">
            <h3>03. Threat Correlation</h3>
            <p>
                Identify candidate relationships
                between indicators using shared context.
            </p>
        </div>

        <div class="feature">
            <h3>04. MITRE ATT&CK Mapping</h3>
            <p>
                Associate selected intelligence with
                curated ATT&CK technique mappings.
            </p>
        </div>

    </div>

    <div class="notice">
        Correlations are analytical candidates, not proof
        of threat actor attribution. Evidence scores are
        heuristic measures, not probabilities.
    </div>

    <script>

    async function loadStats() {

        try {

            const response = await fetch("/status", {
                headers: {
                    "Accept": "application/json"
                }
            });

            const data = await response.json();

            const labels = [
                ["indicators", "Indicators"],
                ["evidence", "Evidence Records"],
                ["relationships", "Relationships"],
                ["sources", "Intelligence Sources"]
            ];

            document.getElementById("stats").innerHTML =
                labels.map(([key, label]) => `

                    <div class="card">
                        <div class="label">${label}</div>
                        <div class="value">${data[key] ?? 0}</div>
                    </div>

                `).join("");

        } catch (error) {

            console.error("Dashboard statistics unavailable", error);

        }

    }

    loadStats();

    </script>
    """

    return HTMLResponse(
        themed_page(
            "Welcome to SentinelIntel",
            "Your cyber threat intelligence workspace.",
            content
        )
    )


# ============================================================
# HEALTH
# ============================================================

@app.get("/health")
def health(request: Request):

    data = {
        "status": "ok",
        "service": "SentinelIntel"
    }

    if wants_html(request):

        content = """

        <div class="grid">

            <div class="card">
                <div class="label">API STATUS</div>
                <div class="value">ONLINE</div>
                <span class="badge">Operational</span>
                <p class="muted">
                    SentinelIntel API is responding.
                </p>
            </div>

            <div class="card">
                <div class="label">SERVICE</div>
                <div class="value">Active</div>
                <p class="muted">
                    Cyber Threat Intelligence Platform
                </p>
            </div>

        </div>

        <div class="card">

            <h2>System Information</h2>

            <p>Service: SentinelIntel</p>
            <p>Status: Operational</p>
            <p>Health endpoint: /health</p>

        </div>

        <div class="notice">
            This endpoint confirms API availability.
            It does not independently validate external
            intelligence feed availability.
        </div>

        """

        return HTMLResponse(
            themed_page(
                "System Health",
                "Monitor the operational status of SentinelIntel.",
                content
            )
        )

    return data


# ============================================================
# STATUS / STATISTICS
# ============================================================

@app.get("/status")
def status(request: Request):

    c = connect()

    try:

        data = counts(c)

        if wants_html(request):

            cards = ""

            labels = {
                "indicators": "Indicators",
                "sources": "Intelligence Sources",
                "evidence": "Evidence Records",
                "relationships": "Candidate Relationships"
            }

            for key, label in labels.items():

                cards += f"""
                <div class="card">

                    <div class="label">{label}</div>

                    <div class="value">
                        {data.get(key, 0)}
                    </div>

                </div>
                """

            content = f"""
            <div class="grid">
                {cards}
            </div>

            <div class="notice">
                Statistics represent records currently stored
                in the SentinelIntel SQLite database.
            </div>
            """

            return HTMLResponse(
                themed_page(
                    "Intelligence Statistics",
                    "A snapshot of the intelligence stored in your platform.",
                    content
                )
            )

        return data

    finally:
        c.close()


# ============================================================
# INDICATORS
# ============================================================

@app.get("/indicators")
def indicators(request: Request, limit: int = 100):

    if not 1 <= limit <= 1000:

        raise HTTPException(
            status_code=400,
            detail="limit must be between 1 and 1000"
        )

    c = connect()

    try:

        rows = [
            dict(r)
            for r in c.execute(
                """
                SELECT *
                FROM indicators
                ORDER BY last_seen DESC
                LIMIT ?
                """,
                (limit,)
            )
        ]

        if wants_html(request):

            table_rows = ""

            for item in rows:

                table_rows += f"""
                <tr>

                    <td>{esc(item.get("id"))}</td>

                    <td>{esc(item.get("value"))}</td>

                    <td>
                        <span class="badge">
                            {esc(item.get("indicator_type"))}
                        </span>
                    </td>

                    <td>{esc(item.get("first_seen"))}</td>

                    <td>{esc(item.get("tags"))}</td>

                </tr>
                """

            content = f"""

            <div class="card">

                <div class="label">
                    Indicators retrieved
                </div>

                <div class="value">
                    {len(rows)}
                </div>

            </div>

            <div class="card table-wrap">

                <table>

                    <thead>

                        <tr>
                            <th>ID</th>
                            <th>Indicator</th>
                            <th>Type</th>
                            <th>First Seen</th>
                            <th>Tags</th>
                        </tr>

                    </thead>

                    <tbody>

                        {table_rows or
                        '<tr><td colspan="5">No indicators found.</td></tr>'}

                    </tbody>

                </table>

            </div>

            <div class="notice">
                Indicators are stored as intelligence data.
                The platform does not visit or execute
                malware URLs.
            </div>

            """

            return HTMLResponse(
                themed_page(
                    "Intelligence Indicators",
                    "Explore collected and normalised threat indicators.",
                    content
                )
            )

        return {
            "count": len(rows),
            "items": rows
        }

    finally:
        c.close()


# ============================================================
# CAMPAIGNS / CORRELATIONS
# ============================================================

@app.get("/campaigns")
def campaigns(request: Request):

    c = connect()

    try:

        rows = [
            dict(r)
            for r in c.execute(
                "SELECT * FROM relationships"
            )
        ]

        if wants_html(request):

            table_rows = ""

            for row in rows:

                table_rows += f"""
                <tr>

                    <td>{esc(row.get("id"))}</td>

                    <td>{esc(row.get("left_id"))}</td>

                    <td>{esc(row.get("right_id"))}</td>

                    <td>
                        <span class="badge">
                            {esc(row.get("rel_type"))}
                        </span>
                    </td>

                    <td>{esc(row.get("rationale"))}</td>

                </tr>
                """

            content = f"""

            <div class="card">

                <div class="label">
                    Candidate relationships identified
                </div>

                <div class="value">
                    {len(rows)}
                </div>

            </div>

            <div class="card table-wrap">

                <table>

                    <thead>

                        <tr>
                            <th>ID</th>
                            <th>Left Indicator ID</th>
                            <th>Right Indicator ID</th>
                            <th>Relationship</th>
                            <th>Rationale</th>
                        </tr>

                    </thead>

                    <tbody>

                        {table_rows or
                        '<tr><td colspan="5">No relationships found.</td></tr>'}

                    </tbody>

                </table>

            </div>

            <div class="notice">
                These are candidate relationships based on
                available intelligence context. They do not
                establish common ownership or threat actor
                attribution.
            </div>

            """

            return HTMLResponse(
                themed_page(
                    "Threat Correlations",
                    "Explore candidate relationships between intelligence indicators.",
                    content
                )
            )

        return {
            "count": len(rows),
            "items": rows,
            "note": "Candidate correlations only; not actor attribution."
        }

    finally:
        c.close()


# ============================================================
# SAMPLE INGESTION
# ============================================================

@app.post("/ingest/samples")
def samples():

    c = connect()

    try:

        n = ingest_samples(c)

        return {
            "processed": n,
            "source": "SentinelIntel Sample Bundle"
        }

    finally:
        c.close()


# ============================================================
# ANALYSIS
# ============================================================

@app.post("/analyse")
def analyse():

    c = connect()

    try:

        result = run(c)

        return {
            k: v
            for k, v in result.items()
            if k != "scores"
        }

    finally:
        c.close()


# ============================================================
# LATEST INTELLIGENCE REPORT
# ============================================================

@app.get("/reports/latest")
def latest(request: Request):

    c = connect()

    try:

        result = build(c)

        if wants_html(request):

            report_text = esc(
                json.dumps(
                    result,
                    indent=2,
                    default=str
                )
            )

            content = f"""

            <div class="card">

                <h2>Latest Intelligence Report</h2>

                <p class="muted">
                    Generated from the current SentinelIntel
                    intelligence database.
                </p>

            </div>

            <div class="card">

                <pre>{report_text}</pre>

            </div>

            <div class="notice">
                Interpret findings using their source provenance,
                confidence rationale and analytical limitations.
            </div>

            """

            return HTMLResponse(
                themed_page(
                    "Intelligence Report",
                    "Review the latest structured intelligence output.",
                    content
                )
            )

        return result

    finally:
        c.close()


# ============================================================
# SWAGGER API DOCUMENTATION
# ============================================================

@app.get("/docs", include_in_schema=False)
def custom_docs():

    response = get_swagger_ui_html(
        openapi_url=app.openapi_url,
        title="SentinelIntel API Documentation",
        swagger_ui_parameters={
            "defaultModelsExpandDepth": -1,
            "displayRequestDuration": True,
            "filter": True,
            "persistAuthorization": True
        }
    )

    content = response.body.decode("utf-8")

    dark_css = """

    <style>

    body {
        background: #080f1c !important;
    }

    .swagger-ui {
        color: #e5edf8 !important;
    }

    .swagger-ui .topbar {
        background: #111e30 !important;
    }

    .swagger-ui .topbar-wrapper img {
        display: none;
    }

    .swagger-ui .topbar-wrapper:after {
        content: "SENTINELINTEL";
        color: #40dfbd;
        font-size: 20px;
        font-weight: bold;
        letter-spacing: 3px;
    }

    .swagger-ui .info .title,
    .swagger-ui .opblock-tag {
        color: #40dfbd !important;
    }

    .swagger-ui .info p,
    .swagger-ui .info li,
    .swagger-ui .opblock-description-wrapper p {
        color: #9eafc5 !important;
    }

    .swagger-ui .scheme-container,
    .swagger-ui section.models {
        background: #111e30 !important;
        border: 1px solid #253750 !important;
    }

    .swagger-ui .opblock {
        background: #111e30 !important;
        border-color: #253750 !important;
    }

    .swagger-ui .opblock .opblock-summary-description,
    .swagger-ui .opblock .opblock-summary-path {
        color: #e5edf8 !important;
    }

    .swagger-ui table thead tr th,
    .swagger-ui table tbody tr td {
        color: #e5edf8 !important;
    }

    .swagger-ui .model-box {
        background: #111e30 !important;
    }

    .swagger-ui select,
    .swagger-ui input,
    .swagger-ui textarea {
        background: #111e30 !important;
        color: #e5edf8 !important;
        border: 1px solid #253750 !important;
    }

    .swagger-ui .btn {
        border-color: #40dfbd !important;
        color: #40dfbd !important;
    }

    .swagger-ui .btn.execute {
        background: #40dfbd !important;
        color: #07151a !important;
    }

    .swagger-ui .response-col_status {
        color: #40dfbd !important;
    }

    </style>

    """

    content = content.replace(
        "</head>",
        dark_css + "</head>"
    )

    return HTMLResponse(content)


# ============================================================
# OPENAPI SCHEMA
# ============================================================

@app.get("/openapi.json", include_in_schema=False)
def openapi_schema():

    return JSONResponse(app.openapi())
