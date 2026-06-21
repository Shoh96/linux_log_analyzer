import os
import logging
from contextlib import asynccontextmanager
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from fastapi.templating import Jinja2Templates
from fastapi.middleware.cors import CORSMiddleware

from src.database import init_db
from src.web.router import router

# Setup templates directory path
current_dir = os.path.dirname(os.path.abspath(__file__))
templates_dir = os.path.join(current_dir, "templates")

# Initialize Jinja2 templates
templates = Jinja2Templates(directory=templates_dir)

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("analyzer.web")

@asynccontextmanager
async def lifespan(app: FastAPI):
    # Initialize DB tables on web startup
    logger.info("Initializing database schema on startup...")
    try:
        await init_db()
        logger.info("Database schema initialized successfully.")
    except Exception as e:
        logger.error(f"Failed to initialize database: {e}")
    yield

app = FastAPI(
    title="Linux Log Analyzer Dashboard",
    description="Production SRE dashboard and API endpoints for log analytics.",
    version="1.0.0",
    lifespan=lifespan
)

# CORS configurations
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Mount the router
app.include_router(router)

@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception):
    logger.exception(f"Unhandled exception occurred: {exc}")
    return JSONResponse(
        status_code=500,
        content={"detail": "An internal server error occurred.", "message": str(exc)},
    )
