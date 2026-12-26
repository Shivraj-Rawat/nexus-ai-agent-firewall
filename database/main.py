"""FastAPI application. Run from the repository root:

    uvicorn backend.main:app --reload
"""
from __future__ import annotations

import os
from typing import Any, Dict, List, Optional

from fastapi import FastAPI, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from backend.agent import DEMO_TASKS
from backend.approvals import ApprovalError
from backend.database import SqliteStorage
from backend.firewall import Firewall
from backend.schemas import (ApprovalView, ApproveRequest, ApproveResponse, HealthResponse,
                             LogEntry, ScanRequest, ScanResponse, TaskRequest, TaskResponse)

SERVICE = "nexus-ai-agent-firewall"
VERSION = "1.0.0"
_DEFAULT_ORIGINS = ("http://localhost:3000,http://127.0.0.1:3000,"
                    "http://localhost:5173,http://127.0.0.1:5173")


def create_app(firewall: Optional[Firewall] = None) -> FastAPI:
    """App factory. Tests inject a Firewall with fake clock/detector/storage;
    Member 3 can inject a Firewall(storage=SqliteStorage(...))."""
    fw = firewall or Firewall()
    app = FastAPI(title="Nexus AI Agent Firewall", version=VERSION,
                  description="Detects prompt injection, enforces tool permissions and "
                              "human approval for AI agent actions (PS-43).")
    app.state.firewall = fw

    origins = [o.strip() for o in os.environ.get("NEXUS_CORS_ORIGINS", _DEFAULT_ORIGINS).split(",")
               if o.strip()]
    app.add_middleware(CORSMiddleware, allow_origins=origins, allow_methods=["GET", "POST"],
                       allow_headers=["Content-Type"])

    @app.exception_handler(ApprovalError)
    async def _approval_error(_: Request, exc: ApprovalError) -> JSONResponse:
        return JSONResponse(status_code=exc.status_code, content={"detail": str(exc)})

    @app.get("/health", response_model=HealthResponse, tags=["system"])
    def health() -> Dict[str, str]:
        return {"status": "ok", "service": SERVICE, "version": VERSION}

    @app.post("/scan", response_model=ScanResponse, tags=["firewall"])
    def scan(req: ScanRequest) -> Dict[str, Any]:
        """Run the detector on text. ``decision`` is a content verdict, not an authorization."""
        return fw.scan_text(req.text)

    @app.post("/task", response_model=TaskResponse, tags=["firewall"])
    def task(req: TaskRequest) -> Dict[str, Any]:
        """Run a task through the mock agent; every proposed action is policy-checked."""
        return fw.run_task(req)

    @app.get("/approvals", response_model=List[ApprovalView], tags=["approvals"])
    def approvals(status: Optional[str] = Query(
            None, pattern=r"^(pending|approved|rejected|expired|used)$")) -> List[Dict[str, Any]]:
        """List approval requests (newest first); optional ?status= filter."""
        return fw.list_approvals(status)

    @app.post("/approve/{approval_id}", response_model=ApproveResponse, tags=["approvals"])
    def approve(approval_id: str, req: Optional[ApproveRequest] = None) -> Dict[str, Any]:
        """Approve (executes the exact stored action once) or reject. 404 unknown, 409 already
        decided/used, 410 expired, 403 integrity failure."""
        return fw.decide_approval(approval_id, req or ApproveRequest())

    @app.get("/logs", response_model=List[LogEntry], tags=["audit"])
    def logs(limit: int = Query(100, ge=1, le=1000), offset: int = Query(0, ge=0)) -> List[Dict[str, Any]]:
        """Audit log, newest first."""
        return fw.list_logs(limit, offset)

    # --- convenience endpoints for the demo / frontend -------------------
    @app.get("/demo-tasks", tags=["demo"])
    def demo_tasks() -> List[Dict[str, str]]:
        """Ready-made tasks covering safe/suspicious email, files and unknown tools."""
        return DEMO_TASKS

    @app.get("/outbox", tags=["demo"])
    def outbox() -> List[Dict[str, Any]]:
        """The SIMULATED outbox (nothing is ever really sent)."""
        return fw.toolbox.outbox

    return app


app = create_app(Firewall(storage=SqliteStorage()))
