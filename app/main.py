
from fastapi import FastAPI
from fastapi.responses import HTMLResponse

app = FastAPI(
    title="Agentic SOC Triage Console",
    description="Local AI-powered security alert investigation system",
    version="0.1.0"
)


@app.get("/", response_class=HTMLResponse)
async def home():
    return """
    <html>
        <head>
            <title>Agentic SOC Console</title>
        </head>
        <body>
            <h1>Agentic SOC Triage Console</h1>
            <p>Security monitoring system is running.</p>
            <p>Local AI investigation engine: Initializing</p>
        </body>
    </html>
    """


@app.get("/health")
async def health():
    return {
        "status": "healthy",
        "application": "Agentic SOC Triage Console",
        "version": "0.1.0"
    }
