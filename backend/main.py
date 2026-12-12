from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from routers import analysis, chat, graph, ingest, report

app = FastAPI(title="BreachScope AI", version="0.3.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",  # Vite default
        "http://localhost:5174",  # Vite fallback port
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/api/health")
def health():
    from ai.client import get_ai_status
    status = get_ai_status()
    return {
        "status": "ok",
        "ai_mode": status["ai_mode"],
        "model": status["model"],
        "ai_error": status["ai_error"],
        "version": "0.3.0",
    }


# Ingest: upload + sample
app.include_router(ingest.router, prefix="/api")

# Analysis: analyse, alerts, chains
app.include_router(analysis.router, prefix="/api")

# Graph
app.include_router(graph.router, prefix="/api")

# Report (stub)
app.include_router(report.router, prefix="/api")

# Chat (stub)
app.include_router(chat.router, prefix="/api")
