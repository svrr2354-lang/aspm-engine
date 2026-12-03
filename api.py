import time
from typing import List, Dict, Any, Optional
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
from neo4j import GraphDatabase

# Import Stage 3 (Cyclic LangGraph Swarm) and Stage 4 (MCP Remediation Tools)
from agent_swarm import build_aspm_graph, NEO4J_URI, NEO4J_AUTH, MAX_RETRIES
from aspm_mcp_server import verify_patch_in_sandbox, deliver_github_sub_pr

app = FastAPI(
    title="ASPM AI Remediation Engine API",
    description="GraphRAG & Self-Healing Multi-Agent Vulnerability Triage, Docker Sandbox Verification, and PR Gateway",
    version="3.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

aspm_swarm = build_aspm_graph()


# ==================== PYDANTIC SCHEMAS ====================

class RemediateRequest(BaseModel):
    cve_id: str = Field(..., example="CWE-601", description="The CVE or CWE ID to triage and remediate")
    base_branch: str = Field(
        default="main",
        example="legacy-v1",
        description="Target branch for the Option B Sub-PR (e.g. 'main' or 'legacy-v1')",
    )


class RemediateResponse(BaseModel):
    cve_id: str
    service: str
    reachable: bool
    blast_radius: List[str]
    vuln_details: Dict[str, Any]
    triage_reasoning: str
    remediation_plan: Optional[str] = None
    code_patch: Optional[str] = None
    # Stage 3 Docker Sandbox QA Telemetry
    sandbox_passed: bool = False
    retry_count: int = 0
    max_retries: int = MAX_RETRIES
    target_files: List[str] = []
    compiler_error: Optional[str] = None
    # Stage 4 MCP Delivery Telemetry
    sandbox_verification: Optional[Dict[str, Any]] = None
    pr_delivery: Optional[Dict[str, Any]] = None
    execution_time_sec: float


# ==================== API ENDPOINTS ====================

@app.get("/api/v1/health")
def health_check():
    """Checks API readiness and verifies connectivity to Neo4j."""
    try:
        with GraphDatabase.driver(NEO4J_URI, auth=NEO4J_AUTH) as driver:
            with driver.session() as session:
                session.run("RETURN 1")
        return {
            "status": "healthy",
            "neo4j": "connected",
            "swarm_engine": "ready (4-node self-healing)",
            "docker_sandbox": "enabled",
            "mcp_stage4": "ready",
        }
    except Exception as e:
        raise HTTPException(status_code=503, detail=f"Database connection failed: {str(e)}")


@app.get("/api/v1/vulnerabilities")
def list_vulnerabilities():
    """Returns all vulnerabilities currently attached to microservices in Neo4j."""
    query = """
    MATCH (m:Microservice)-[:HAS_VULNERABILITY]->(v:Vulnerability)
    RETURN v.id AS cve_id, m.name AS service, v.severity AS severity,
           v.type AS type, v.package AS package, v.description AS description
    ORDER BY v.severity DESC, v.id ASC
    """
    try:
        with GraphDatabase.driver(NEO4J_URI, auth=NEO4J_AUTH) as driver:
            with driver.session() as session:
                records = session.run(query)
                vulns = [dict(r) for r in records]
        return {"total": len(vulns), "vulnerabilities": vulns}
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to query Neo4j: {str(e)}")


@app.post("/api/v1/remediate", response_model=RemediateResponse)
def remediate_vulnerability(request: RemediateRequest):
    """
    Triggers Stage 3 (Analyst -> Planner -> Coder <-> Docker Sandbox QA) followed by
    Stage 4 MCP Tools (Git Apply Check -> Sub-PR Delivery) only if Sandbox QA passes.
    """
    start_time = time.time()

    initial_state = {
        "cve_id": request.cve_id.strip(),
        "service": "",
        "vuln_details": {},
        "blast_radius": [],
        "is_reachable": False,
        "retrieved_context": "",
        "target_files": [],
        "triage_reasoning": "",
        "remediation_plan": "",
        "code_patch": "",
        "retry_count": 0,
        "compiler_error": "",
        "sandbox_passed": False,
    }

    try:
        final_state = aspm_swarm.invoke(initial_state)
    except ValueError as ve:
        raise HTTPException(status_code=404, detail=str(ve))
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Swarm execution error: {str(e)}")

    if not final_state or not final_state.get("service"):
        raise HTTPException(
            status_code=404,
            detail=f"Vulnerability '{request.cve_id}' not found in the Neo4j architecture graph.",
        )

    is_reach = bool(final_state.get("is_reachable", False))
    service = str(final_state.get("service", ""))
    cve_id = str(final_state.get("cve_id", request.cve_id))
    raw_patch = final_state.get("code_patch") or ""
    vuln_details = dict(final_state.get("vuln_details") or {})
    blast_radius = list(final_state.get("blast_radius") or [])
    triage_reasoning = str(final_state.get("triage_reasoning", ""))
    remediation_plan = final_state.get("remediation_plan") or ""

    # Stage 3 Docker Sandbox QA Telemetry
    sandbox_passed = bool(final_state.get("sandbox_passed", False))
    retry_count = int(final_state.get("retry_count", 0))
    target_files = list(final_state.get("target_files") or [])
    compiler_error = final_state.get("compiler_error") or None

    sandbox_res = None
    pr_res = None

    # Safety Gate: Only run Stage 4 MCP & GitHub PR delivery if reachable AND Docker Sandbox passed
    if is_reach and sandbox_passed and raw_patch:
        sandbox_res = verify_patch_in_sandbox(
            cve_id=cve_id,
            service=service,
            raw_patch=raw_patch,
        )

        if sandbox_res.get("verified"):
            pr_res = deliver_github_sub_pr(
                cve_id=cve_id,
                service=service,
                severity=str(vuln_details.get("severity", "HIGH")),
                vuln_type=str(vuln_details.get("type", "SAST")),
                package=str(vuln_details.get("package", "unknown")),
                blast_radius=blast_radius,
                triage_reasoning=triage_reasoning,
                remediation_plan=remediation_plan,
                clean_patch=sandbox_res["clean_patch"],
                base_branch=request.base_branch.strip() or "main",
            )
            sandbox_res.pop("clean_patch", None)

    elapsed = round(time.time() - start_time, 2)

    return RemediateResponse(
        cve_id=cve_id,
        service=service,
        reachable=is_reach,
        blast_radius=blast_radius,
        vuln_details=vuln_details,
        triage_reasoning=triage_reasoning,
        remediation_plan=remediation_plan or None,
        code_patch=raw_patch or None,
        sandbox_passed=sandbox_passed,
        retry_count=retry_count,
        max_retries=MAX_RETRIES,
        target_files=target_files,
        compiler_error=compiler_error,
        sandbox_verification=sandbox_res,
        pr_delivery=pr_res,
        execution_time_sec=elapsed,
    )