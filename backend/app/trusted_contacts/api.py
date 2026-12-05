"""Synthetic-only API. Secrets and invitation material travel only in JSON bodies."""
from contextlib import contextmanager
from typing import Annotated, Literal
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from fastapi import APIRouter, Depends
from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.security import authenticate

from .service import forbidden

Identifier = Annotated[str, Field(pattern=r"^[a-f0-9]{32}$")]
Token = Annotated[str, Field(pattern=r"^[A-Za-z0-9_-]{43}$")]


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class ChallengeRequest(Strict):
    action: Literal["invite", "accept", "confirm", "automatic", "resume", "rotate", "enable", "share"]
    target: str = Field(pattern=r"^[a-f0-9]{32}(:[a-f0-9]{32})?$")
    secret: Token


class Challenge(Strict):
    challenge: Token


class Invite(Challenge):
    recipient: Identifier


class Redeem(Strict):
    token: Token
    phrase: str = Field(pattern=r"^[a-f0-9]{16}$")


class Accept(Challenge):
    timezone: str = Field(default="UTC", max_length=80)

    @field_validator("timezone")
    @classmethod
    def valid_timezone(cls, value):
        try:
            ZoneInfo(value)
        except (ZoneInfoNotFoundError, ValueError):
            raise ValueError("Invalid timezone")
        return value


class Source(Strict):
    alert: Identifier


class Share(Source, Challenge):
    pass


class Automatic(Strict):
    enabled: bool
    challenge: Token | None = None


class Preview(Strict):
    owner_alias: str
    priority: Literal["assistance_requested"]
    time_bucket: str
    guidance_code: Literal["check_in_privately"]


class Warning(Preview):
    id: Identifier
    acknowledged: bool


def router(store, contacts, credentials):
    api = APIRouter(prefix="/trusted-contacts")

    @contextmanager
    def account_session(authorization, read_only=False):
        with store.transaction(read_only=read_only) as db:
            yield db, authenticate(db, authorization)["id"]

    @api.get("")
    def overview(authorization: str = Depends(credentials)):
        with account_session(authorization, read_only=True) as (db, actor):
            return contacts.overview(db, actor)

    @api.get("/audit")
    def audit(authorization: str = Depends(credentials)):
        with account_session(authorization, read_only=True) as (db, actor):
            return contacts.audit_history(db, actor)

    @api.post("/challenge")
    def issue(body: ChallengeRequest, authorization: str = Depends(credentials)):
        with account_session(authorization) as (db, actor):
            return {"challenge": contacts.identity.issue(db, actor, body.secret, body.action, body.target)}

    @api.post("/rotate")
    def rotate(body: Challenge, authorization: str = Depends(credentials)):
        with account_session(authorization) as (db, actor):
            return contacts.rotate(db, actor, body.challenge)

    @api.post("/enable")
    def enable(body: Challenge, authorization: str = Depends(credentials)):
        with account_session(authorization) as (db, actor):
            return contacts.set_sharing(db, actor, "enable", body.challenge)

    @api.post("/suspend")
    def suspend(authorization: str = Depends(credentials)):
        with account_session(authorization) as (db, actor):
            if not contacts.generations(db, actor):
                raise forbidden()
            return contacts.set_sharing(db, actor, "suspend")

    @api.post("/resume")
    def resume(body: Challenge, authorization: str = Depends(credentials)):
        with account_session(authorization) as (db, actor):
            return contacts.set_sharing(db, actor, "resume", body.challenge)

    @api.post("/invitations")
    def invite(body: Invite, authorization: str = Depends(credentials)):
        with account_session(authorization) as (db, actor):
            return contacts.invite(db, actor, body.recipient, body.challenge)

    @api.post("/redeem")
    def redeem(body: Redeem, authorization: str = Depends(credentials)):
        with account_session(authorization) as (db, actor):
            return contacts.redeem(db, actor, body.token, body.phrase)

    @api.post("/relationships/{identifier}/accept")
    def accept(identifier: Identifier, body: Accept, authorization: str = Depends(credentials)):
        with account_session(authorization) as (db, actor):
            return contacts.accept(db, actor, identifier, body.challenge, body.timezone)

    @api.post("/relationships/{identifier}/confirm")
    def confirm(identifier: Identifier, body: Challenge, authorization: str = Depends(credentials)):
        with account_session(authorization) as (db, actor):
            return contacts.confirm(db, actor, identifier, body.challenge)

    @api.post("/relationships/{identifier}/revoke")
    def revoke(identifier: Identifier, authorization: str = Depends(credentials)):
        with account_session(authorization) as (db, actor):
            return contacts.end(db, actor, identifier, "owner")

    @api.post("/relationships/{identifier}/opt-out")
    def opt_out(identifier: Identifier, authorization: str = Depends(credentials)):
        with account_session(authorization) as (db, actor):
            return contacts.end(db, actor, identifier, "recipient")

    @api.put("/relationships/{identifier}/automatic")
    def automatic(identifier: Identifier, body: Automatic, authorization: str = Depends(credentials)):
        with account_session(authorization) as (db, actor):
            return contacts.automatic_permission(db, actor, identifier, body.enabled, body.challenge)

    @api.post("/relationships/{identifier}/preview", response_model=Preview)
    def preview(identifier: Identifier, body: Source, authorization: str = Depends(credentials)):
        with account_session(authorization) as (db, actor):
            return contacts.manual(db, actor, identifier, body.alert, preview=True)

    @api.post("/relationships/{identifier}/share")
    def share(identifier: Identifier, body: Share, authorization: str = Depends(credentials)):
        with account_session(authorization) as (db, actor):
            return contacts.manual(db, actor, identifier, body.alert, preview=False, challenge=body.challenge)

    @api.get("/inbox", response_model=list[Warning])
    def inbox(authorization: str = Depends(credentials)):
        with account_session(authorization, read_only=True) as (db, actor):
            return contacts.inbox(db, actor)

    @api.post("/inbox/{identifier}/acknowledge")
    def acknowledge(identifier: Identifier, authorization: str = Depends(credentials)):
        with account_session(authorization) as (db, actor):
            return contacts.acknowledge(db, actor, identifier)

    return api
