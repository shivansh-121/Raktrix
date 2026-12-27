"""Route registration for the v1 Control Plane API."""

from fastapi import APIRouter

from app.api.routes import (
    agents,
    ai_and_threats,
    api_security,
    assets,
    auth,
    database_security,
    github,
    governance,
    organizations,
    overview,
    push,
    vulnerabilities,
)

api_router = APIRouter()
api_router.include_router(auth.router)
api_router.include_router(organizations.router)
api_router.include_router(assets.router)
api_router.include_router(overview.router)
api_router.include_router(github.router)
api_router.include_router(vulnerabilities.router)
api_router.include_router(database_security.router)
api_router.include_router(api_security.router)
api_router.include_router(ai_and_threats.router)
api_router.include_router(agents.router)
api_router.include_router(governance.router)
api_router.include_router(push.router)
