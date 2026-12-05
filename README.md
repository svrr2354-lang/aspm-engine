# 🛡️ ASPM Autonomous Remediation Engine

![Python](https://img.shields.io/badge/Python-3.10%2B-blue?logo=python&logoColor=white)
![LangGraph](https://img.shields.io/badge/LangGraph-Multi--Agent%20Swarm-1C3C3C)
![Neo4j](https://img.shields.io/badge/Neo4j-GraphRAG-008CC1?logo=neo4j&logoColor=white)
![ChromaDB](https://img.shields.io/badge/ChromaDB-Vector%20Store-FF6F00)
![Docker](https://img.shields.io/badge/Docker-Compiler%20Sandbox-2496ED?logo=docker&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-Orchestrator-009688?logo=fastapi&logoColor=white)
![Streamlit](https://img.shields.io/badge/Streamlit-Command%20Center-FF4B4B?logo=streamlit&logoColor=white)
![Ollama](https://img.shields.io/badge/Ollama-Local%208GB%20VRAM-000000)

An autonomous, local-first **Application Security Posture Management (ASPM)** platform that ingests microservice architecture and scanner alerts into a **Hybrid GraphRAG** knowledge base, calculates upstream blast radius, generates surgical code patches via a **4-node self-healing LangGraph swarm**, verifies builds inside an **ephemeral Docker compiler sandbox**, and delivers human-in-the-loop **GitHub Sub-PRs** through an **MCP server**.

---

## 🏗️ System Architecture

```mermaid
flowchart TD
    subgraph Stage1 ["Stage 1: Offline Hybrid GraphRAG Ingestion"]
        A1[Microservice Manifests] --> B1[ingest_architecture.py] --> N[(Neo4j Graph DB)]
        A2[SAST/SCA Scanner JSON] --> B2[ingest_vulnerabilities.py] --> N
        A3[Source Code + Manifests + OWASP] --> B3[ingest_code_vectors.py] --> C[(ChromaDB Vector DB)]
    end

    subgraph Stage2 ["Stage 2: Command Center & API Gateway"]
        UI[Streamlit Dashboard :8501] --> API[FastAPI Gateway :8080]
    end

    subgraph Stage3 ["Stage 3: 4-Node Self-Healing LangGraph Swarm (agent_swarm.py)"]
        API --> N1[1. Security Analyst<br/>llama3 + Neo4j Blast Radius]
        N1 -->|Unreachable| END1([Skip & Exit])
        N1 -->|Reachable| N2[2. Principal Architect Planner<br/>llama3 + Scoped ChromaDB RAG]
        N2 --> N3[3. Remediation Coder<br/>qwen2.5-coder:7b SEARCH/REPLACE]
        N3 --> N4[4. Docker Sandbox QA<br/>goimports + go vet / JSON + difflib]
        N4 -->|Fail & Retries < 3<br/>Feed stderr| N3
    end

    subgraph Stage4 ["Stage 4: Safety Gate & MCP Delivery (aspm_mcp_server.py)"]
        N4 -->|sandbox_passed == False| BLOCK([🚫 Block PR Delivery])
        N4 -->|sandbox_passed == True| M1[MCP Tool 1: verify_patch_in_sandbox<br/>git apply --check + .patch]
        M1 --> M2[MCP Tool 2: deliver_github_sub_pr<br/>Branch aspm-fix/cve & Open Sub-PR]
    end

    N -.-> N1
    C -.-> N2
```

---

## ✨ Key Engineering Highlights

* **Hybrid GraphRAG (Neo4j $\rightarrow$ ChromaDB):** Vector search alone cannot trace multi-hop microservice call paths. **Agent 1** traverses Neo4j (`[:CALLS*1..5]`) to compute upstream blast radius and public reachability, then writes `service` and `type` (`SAST` vs `SCA`) into `AgentState` as hard metadata filters for ChromaDB—preventing cross-service retrieval noise across polyglot monorepos.
* **Deterministic Tooling Over Prompt Hacks:** Instead of asking a 7B LLM to manually maintain Go `import (...)` blocks or raw git hunk line numbers, the sandbox executes `goimports -w` inside an ephemeral Docker container (`aspm-go-sandbox:1.21`) and computes mathematically valid unified diffs via Python's `difflib`.
* **Cyclic Self-Healing Compiler Loop:** Every Go patch is compiled against `go vet ./...` (or `go mod edit -json` for `go.mod`) inside Docker using persistent module/build cache volumes (`aspm-go-cache`, `aspm-go-build-cache`). Compiler `stderr` is fed back into `qwen2.5-coder:7b` for up to 3 attempts, while a `finally` block guarantees the local working tree is always restored cleanly.
* **API Safety Gate & Human-in-the-Loop GitHub Sub-PRs:** FastAPI enforces a strict gate (`is_reachable and sandbox_passed`) before invoking Stage 4 MCP tools. Verified patches pass `git apply --check`, export local `.patch` + `_PR_SUMMARY.md` artifacts, and open idempotent GitHub Sub-PRs targeting a configured base branch for human review.
* **8GB VRAM Local Execution:** Designed to run 100% locally with zero API costs using Ollama (`llama3`, `qwen2.5-coder:7b`, `nomic-embed-text`), dynamic token-budgeted RAG (`4,500` chars), and bounded context windows (`6144` tokens).

---

## 🧪 Verified Vulnerability Coverage

Tested end-to-end against a vulnerable snapshot (`v0.3.5`) of Google Cloud's **Online Boutique** (`microservices-demo`):

| Vulnerability ID | Category | Target Microservice | Target File | Verification Engine |
| :--- | :--- | :--- | :--- | :--- |
| **`CWE-601`** | Go SAST | `frontend` | `src/frontend/handlers.go` | Docker `goimports` + `go vet ./...` + `git apply --check` |
| **`CVE-2021-38561`** | Go SCA | `checkoutservice` | `src/checkoutservice/go.mod` | Docker `go mod edit -json` + `git apply --check` |
| **`CVE-2022-24999`** | Node.js SCA | `currencyservice` | `src/currencyservice/package.json` | JSON syntax & `dependencies` validator + `git apply --check` |

---

## 📁 Project Structure

```text
aspm-engine/
├── ingest_architecture.py      # Stage 1A: Populates Neo4j (:Microservice)-[:CALLS]-> topology
├── ingest_vulnerabilities.py   # Stage 1B: Attaches scanner alerts (:Vulnerability) to Neo4j services
├── ingest_code_vectors.py      # Stage 1C: Chunks & embeds code, manifests, .proto & OWASP rules into ChromaDB
├── agent_swarm.py              # Stage 3:  4-node cyclic LangGraph swarm + Docker Sandbox QA engine
├── aspm_mcp_server.py          # Stage 4:  MCP server exposing git apply check & PyGithub Sub-PR tools
├── api.py                      # Stage 2:  FastAPI gateway with Safety Gate & QA telemetry endpoints
├── dashboard.py                # Stage 2:  Streamlit ASPM Command Center UI
├── Dockerfile.go-sandbox       # Ephemeral golang:1.21-alpine + goimports@v0.20.0 compiler sandbox
├── docker-compose.yml          # Local Neo4j (7474/7687) & ChromaDB (8000) infrastructure
├── remediations/               # Generated .patch and _PR_SUMMARY.md audit bundles
└── online-boutique/            # Local clone of target fork (microservices-demo @ v0.3.5)
```

---

## 🚀 Quickstart (Local Setup)

### Prerequisites
* **Docker Desktop** (running locally)
* **Ollama** installed with an 8GB+ GPU (or CPU fallback)
* **Python 3.10+** and **Git**

### 1. Pull Required Local Models
```bash
ollama pull llama3
ollama pull qwen2.5-coder:7b
ollama pull nomic-embed-text
```

### 2. Start Databases & Build the Go Sandbox Image
```bash
# Start Neo4j and ChromaDB
docker-compose up -d

# Build the deterministic Go + goimports compiler sandbox
docker build -f Dockerfile.go-sandbox -t aspm-go-sandbox:1.21 .
```
*(Ensure your Neo4j credentials in `docker-compose.yml` match `NEO4J_AUTH` in `agent_swarm.py`.)*

### 3. Clone Target Fork & Configure `.env`
Fork `GoogleCloudPlatform/microservices-demo` to your GitHub account, then clone it into `online-boutique/` at `v0.3.5`:
```bash
git clone [https://github.com/](https://github.com/)<your-username>/microservices-demo.git online-boutique
cd online-boutique && git checkout v0.3.5 && cd ..
```

Create a `.env` file in `aspm-engine/` (optional—if omitted, Stage 4 runs in local-bundle mode without pushing to GitHub):
```env
GITHUB_TOKEN=ghp_your_personal_access_token
GITHUB_REPO=<your-username>/microservices-demo
```

### 4. Install Python Dependencies & Run Stage 1 Ingestion
```bash
python -m venv .venv
# Windows PowerShell: .\.venv\Scripts\Activate.ps1
# macOS/Linux:        source .venv/bin/activate

pip install fastapi uvicorn streamlit pandas requests neo4j langchain-ollama langchain-chroma langgraph mcp PyGithub python-dotenv

# Run ingestion in order
python ingest_architecture.py
python ingest_vulnerabilities.py
python ingest_code_vectors.py
```

### 5. Launch the API Gateway & Dashboard
Open two terminals (with `.venv` activated):

```bash
# Terminal 1 — FastAPI Orchestrator (Swagger UI at [http://127.0.0.1:8080/docs](http://127.0.0.1:8080/docs))
uvicorn api:app --reload --port 8080
```

```bash
# Terminal 2 — Streamlit Command Center (UI at http://localhost:8501)
streamlit run dashboard.py
```

---

## 📸 Dashboard & Live Run Walkthrough

> **Tip:** Drop your live run screenshots into `docs/screenshots/` to render them directly on GitHub:
>
> | View | Path |
> | :--- | :--- |
> | **Command Center & Neo4j Inventory** | `docs/screenshots/dashboard-overview.png` |
> | **Docker QA Passed + Live GitHub Sub-PR Banner** | `docs/screenshots/cwe-601-passed.png` |
> | **Safety Gate Blocking a Failed Build** | `docs/screenshots/safety-gate-blocked.png` |
> | **Deterministic Diff & MCP Telemetry** | `docs/screenshots/diff-and-telemetry.png` |

---

## ⚖️ Engineering Trade-offs & Production Roadmap

Running an autonomous security remediation pipeline on **8GB of local VRAM** surfaces real systems-engineering trade-offs that directly inform a production rollout:

1. **Syntax Verification vs. Semantic Correctness (7B Model Ceiling):**
   `go vet ./...` proves type safety and compilation, not security logic. Quantized 7B models can occasionally generate code that compiles cleanly but contains subtle logic flaws (e.g., an inverted redirect check on `CWE-601` or a hallucinated npm package version on `CVE-2022-24999`). This is why **human-in-the-loop PR review** remains mandatory and why the **API Safety Gate** blocks unverified diffs automatically.
2. **Deterministic SCA Version Resolution (Next Upgrade):**
   In production, SCA dependency bumps should read the exact `FixedVersion` field directly from Trivy/Grype JSON output and apply it deterministically via `go get` / `npm pkg set`, rather than relying on LLM parametric memory for package version numbers.
3. **Semantic Security Critic & Unit Test Gate:**
   Adding a post-compilation **Security Critic** node (backed by a 32B+ or frontier model) and running `go test ./...` / `npm test` inside the Docker sandbox closes the gap between "compiles" and "securely remediated without regressions."
4. **Stateful Multi-Turn Workspace & Eval Harness:**
   Replacing stateless retry resets with a persistent scratch workspace and benchmarking prompt/model changes across a fixed suite of 10+ multi-language CVEs ensures measurable pass-rate improvements.

---

## 📜 License

MIT License — built for educational and portfolio demonstration against a forked test repository.