"""Indicadores de compromiso normalizados (F2-01)."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

__all__ = ["IoC", "IoCType"]


class IoCType(StrEnum):
    """Tipos de indicador admitidos en el núcleo."""

    IPV4 = "ipv4"
    IPV6 = "ipv6"
    DOMAIN = "domain"
    URL = "url"
    EMAIL = "email"
    MD5 = "md5"
    SHA1 = "sha1"
    SHA256 = "sha256"
    SHA512 = "sha512"
    CVE = "cve"
    REGISTRY = "registry"
    MAC = "mac"
    USER_AGENT = "user_agent"
    JWT = "jwt"
    API_KEY = "api_key"


class IoC(BaseModel):
    """Indicador único por ``(case_id, type, value_norm)``."""

    model_config = ConfigDict(extra="forbid", validate_assignment=True)

    id: int | None = Field(default=None, ge=1)
    case_id: int = Field(ge=1)
    type: IoCType
    value: str = Field(min_length=1)
    value_norm: str = Field(min_length=1)

    first_seen: datetime
    last_seen: datetime
    count: int = Field(default=1, ge=1)
    risk_score: int = Field(default=0, ge=0, le=100)
    confidence: float = Field(default=0.0, ge=0.0, le=1.0)
    classification: str | None = None
    sources: list[str] = Field(default_factory=list)
    score_breakdown: dict[str, Any] = Field(default_factory=dict)

    @field_validator("first_seen", "last_seen")
    @classmethod
    def _normalize_utc(cls, value: datetime) -> datetime:
        if value.tzinfo is None:
            return value.replace(tzinfo=UTC)
        return value.astimezone(UTC)

    @model_validator(mode="after")
    def _check_window(self) -> IoC:
        if self.last_seen < self.first_seen:
            raise ValueError("last_seen no puede ser anterior a first_seen.")
        return self

    def observe(self, seen_at: datetime) -> None:
        """Actualiza la ventana temporal y el contador de ocurrencias."""

        moment = seen_at if seen_at.tzinfo is not None else seen_at.replace(tzinfo=UTC)
        moment = moment.astimezone(UTC)
        self.first_seen = min(self.first_seen, moment)
        self.last_seen = max(self.last_seen, moment)
        self.count += 1
