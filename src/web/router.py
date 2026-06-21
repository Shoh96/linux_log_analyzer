import os
from fastapi import APIRouter, Depends, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy.ext.asyncio import AsyncSession

from src.database import get_db
from src.analyzer import LogAnalyzer

router = APIRouter()

# Initialize template rendering engine
templates = Jinja2Templates(directory=os.path.join(os.path.dirname(__file__), "templates"))

def prefers_json(request: Request, format: str = None) -> bool:
    if format == "json":
        return True
    accept = request.headers.get("accept", "")
    if "text/html" in accept:
        return False
    if "application/json" in accept:
        return True
    return False

@router.get("/")
async def root():
    return RedirectResponse(url="/summary")

@router.get("/summary")
async def summary(request: Request, format: str = None, db: AsyncSession = Depends(get_db)):
    data = await LogAnalyzer.get_summary(db)
    if prefers_json(request, format):
        return JSONResponse(content=data)
    
    return templates.TemplateResponse(
        request=request,
        name="dashboard.html",
        context={
            "active_tab": "summary",
            "summary": data,
            "data": data
        }
    )

@router.get("/errors")
async def errors(request: Request, format: str = None, db: AsyncSession = Depends(get_db)):
    data = await LogAnalyzer.get_errors(db)
    if prefers_json(request, format):
        return JSONResponse(content=data)
    
    # We also fetch summary for top-level stats
    summary_data = await LogAnalyzer.get_summary(db)
    return templates.TemplateResponse(
        request=request,
        name="dashboard.html",
        context={
            "active_tab": "errors",
            "summary": summary_data,
            "data": data
        }
    )

@router.get("/security")
async def security(request: Request, format: str = None, db: AsyncSession = Depends(get_db)):
    data = await LogAnalyzer.get_security_report(db)
    if prefers_json(request, format):
        return JSONResponse(content=data)
    
    summary_data = await LogAnalyzer.get_summary(db)
    return templates.TemplateResponse(
        request=request,
        name="dashboard.html",
        context={
            "active_tab": "security",
            "summary": summary_data,
            "data": data
        }
    )

@router.get("/traffic")
async def traffic(request: Request, format: str = None, db: AsyncSession = Depends(get_db)):
    data = await LogAnalyzer.get_traffic_report(db)
    if prefers_json(request, format):
        return JSONResponse(content=data)
    
    summary_data = await LogAnalyzer.get_summary(db)
    return templates.TemplateResponse(
        request=request,
        name="dashboard.html",
        context={
            "active_tab": "traffic",
            "summary": summary_data,
            "data": data
        }
    )
