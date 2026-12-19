This directory contains the technical documentation, architecture diagrams, API reference, and test validation results for the **BioWard** Medical Identity Theft Investigation platform.

## Contents

- [`AGENT_ORCHESTRATION.md`](./AGENT_ORCHESTRATION.md) — Documentation of the custom `OrchestratorAgent` framework, CMIA/SB 1120/AB 3030 guardrails, and tool integrations.
- [`BACKEND_FRAMEWORK.md`](./BACKEND_FRAMEWORK.md) — Documentation of the FastAPI backend, HMAC-SHA256 authentication, RBAC, and SQLite persistence.
- [`API_REFERENCE.md`](./API_REFERENCE.md) — HTTP endpoint reference, authorized roles, and request/response schemas.
- [`TEST_RESULTS.md`](./TEST_RESULTS.md) — Actual `pytest` execution results (41/41 passed) mapped to required workflows.
- [`agent_workflow.mmd`](./agent_workflow.mmd) — Mermaid diagram of the agent orchestration workflow.
- [`backend_architecture.mmd`](./backend_architecture.mmd) — Mermaid diagram of the backend architecture.

## Relationship Between Frameworks

The **Backend Framework** (`src/app.py`, `src/auth.py`, `src/storage.py`) serves as the secure, role-gated HTTP and persistence layer for the three Base44 portals (Pharmacist, Patient, Administrator). When a Pharmacist submits an incident report via `POST /cases`, the backend invokes the **Agent Orchestration Framework** (`src/agents.py`, `src/tools.py`) to validate completeness, gather synthetic evidence, build a CMIA-redacted payload, and enforce human-in-the-loop approval and emergency halt controls.

## Reproducing the Project

```bash
# Activate virtual environment
source .venv/bin/activate

# Run automated tests
python -m pytest -v

# Run standalone agent demo scenarios
python src/main.py
```
