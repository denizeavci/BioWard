"""Role-based authentication for BioWard FastAPI endpoints."""

import hmac
import os
from dataclasses import dataclass
from typing import Dict, Optional

from fastapi import Depends, Header, HTTPException, status


@dataclass(frozen=True)
class AuthenticatedUser:
    user_id: str
    role: str


_REQUIRED_TOKEN_ROLES = (
    ("BIOWARD_ADMIN_TOKEN", "admin-1", "admin"),
    ("BIOWARD_REVIEWER_TOKEN", "reviewer-1", "reviewer"),
    ("BIOWARD_ANALYST_TOKEN", "analyst-1", "analyst"),
)


def _get_token_registry() -> Dict[str, AuthenticatedUser]:
    """Load role tokens from environment variables, failing if any are missing or empty."""
    registry: Dict[str, AuthenticatedUser] = {}
    for env_var, user_id, role in _REQUIRED_TOKEN_ROLES:
        token = os.getenv(env_var)
        if not token or not token.strip():
            raise RuntimeError(
                f"Missing or empty required authentication environment variable: {env_var}"
            )
        registry[token] = AuthenticatedUser(user_id=user_id, role=role)
    return registry


def validate_auth_configuration() -> None:
    """Validate that all required authentication tokens are configured at startup."""
    _get_token_registry()


def get_current_user(
    x_api_key: Optional[str] = Header(default=None, alias="X-API-Key"),
    authorization: Optional[str] = Header(default=None, alias="Authorization"),
) -> AuthenticatedUser:
    """Authenticate caller via X-API-Key or Bearer token."""
    token: Optional[str] = x_api_key
    if not token and authorization and authorization.lower().startswith("bearer "):
        token = authorization[7:].strip()

    if not token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing authentication credentials.",
        )

    for expected_token, user in _get_token_registry().items():
        if hmac.compare_digest(token, expected_token):
            return user

    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid authentication credentials.",
    )


def require_roles(*allowed_roles: str):
    """Dependency factory enforcing role-based access control."""

    def _checker(user: AuthenticatedUser = Depends(get_current_user)) -> AuthenticatedUser:
        if user.role not in allowed_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Role '{user.role}' is not authorized for this action.",
            )
        return user

    return _checker

