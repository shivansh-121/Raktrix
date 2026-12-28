"""Organization and membership Pydantic schemas."""

import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator

from app.models.membership import MembershipRole


class OrganizationCreate(BaseModel):
    """Payload for creating a new multi-tenant organization."""

    name: str = Field(min_length=2, max_length=255)
    slug: str | None = Field(default=None, min_length=2, max_length=100, pattern=r"^[a-z0-9-]+$")
    description: str | None = Field(default=None, max_length=1000)

    @field_validator("name", mode="before")
    @classmethod
    def strip_name(cls, value: object) -> object:
        return value.strip() if isinstance(value, str) else value


class OrganizationUpdate(BaseModel):
    """Payload for updating organization metadata."""

    name: str | None = Field(default=None, min_length=2, max_length=255)
    description: str | None = Field(default=None, max_length=1000)
    is_active: bool | None = None

    @field_validator("name", mode="before")
    @classmethod
    def strip_name(cls, value: object) -> object:
        return value.strip() if isinstance(value, str) else value


class OrganizationResponse(BaseModel):
    """Organization summary scoped to the caller's membership role."""

    id: uuid.UUID
    name: str
    slug: str
    description: str | None
    plan_tier: str
    is_active: bool
    created_at: datetime
    role: MembershipRole

    model_config = ConfigDict(from_attributes=True)


class MemberAddRequest(BaseModel):
    """Payload for adding an existing user to an organization."""

    email: EmailStr
    role: MembershipRole = MembershipRole.VIEWER


class MemberRoleUpdate(BaseModel):
    """Payload for updating a member's organization role."""

    role: MembershipRole


class MemberResponse(BaseModel):
    """Organization member representation exposing UUID identifiers."""

    id: uuid.UUID
    user_id: uuid.UUID
    email: EmailStr
    full_name: str | None
    role: MembershipRole
    created_at: datetime
