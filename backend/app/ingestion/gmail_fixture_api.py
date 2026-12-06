"""Authenticated local controls for the Gmail-shaped fixture flow."""

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ConfigDict, Field

from app.providers.base import TemporaryFailure, Unavailable
from app.providers.simulated import FIXTURES
from app.security import authenticate, has_consent


class _Authorize(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    scanning: bool
    processing: bool


class _Consent(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    granted: bool


class _Fixture(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    fixture: int = Field(ge=0, lt=len(FIXTURES))
    inbox: bool = True


class _Recovery(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    ticket: str = Field(pattern=r"^[0-9a-f]{64}$")


def router(ingestion, credentials, scheduler):
    api = APIRouter(prefix="/simulation/gmail")
    store = ingestion.history.store

    def current_user(authorization: str = Depends(credentials)):
        with store.transaction(read_only=True) as db:
            return authenticate(db, authorization)

    @api.get("")
    def status(authorization: str = Depends(credentials)):
        with store.transaction(read_only=True) as db:
            user = authenticate(db, authorization)
            return ingestion.status(db, user["id"])

    @api.post("/connect")
    def connect(body: _Authorize, user=Depends(current_user)):
        if not (has_consent(user) and body.scanning and body.processing):
            raise HTTPException(403, "Separate scanning and processing consent required")
        if ingestion.history.connect(user["id"], "0") is None:
            raise HTTPException(409, "Synthetic Gmail connection could not be created")
        return {"connected": True}

    @api.put("/retention")
    def retention(body: _Consent, user=Depends(current_user)):
        if not ingestion.worker.retention.set_retention(user["id"], body.granted):
            raise HTTPException(409, "Synthetic Gmail connection is not active")
        return {"retention": body.granted}

    @api.put("/warning-consent")
    def warning_consent(body: _Consent, user=Depends(current_user)):
        ingestion.worker.warnings.set_permission(user["id"], body.granted)
        return {"granted": body.granted}

    @api.get("/warnings")
    def warnings(user=Depends(current_user)):
        return ingestion.worker.warnings.recent(user["id"])

    @api.post("/recover")
    def recover(body: _Recovery, user=Depends(current_user)):
        if not ingestion.recover(user["id"], body.ticket):
            raise HTTPException(409, "Gmail fixture recovery is no longer current")
        return {"recovered": True}

    @api.post("/inject")
    def inject(body: _Fixture, user=Depends(current_user)):
        try:
            ingestion.mailbox.inject(user["id"], body.fixture, body.inbox)
        except Unavailable:
            raise HTTPException(409, "Synthetic Gmail connection is not active") from None
        except TemporaryFailure:
            raise HTTPException(429, "Synthetic Gmail mailbox limit reached") from None
        if scheduler is not None:
            scheduler.wake.set()
        return {"injected": True}

    @api.delete("")
    def disconnect(user=Depends(current_user)):
        ingestion.history.disconnect(user["id"])
        return {"connected": False}

    return api
