from typing import Literal
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError
from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, ConfigDict, Field, model_validator
from app.security import authenticate


class Consent(BaseModel):
    model_config=ConfigDict(extra="forbid",strict=True)
    granted: bool


class Preferences(BaseModel):
    model_config=ConfigDict(extra="forbid",strict=True)
    timezone: str=Field(min_length=1,max_length=80)
    quiet_enabled: bool
    quiet_start: str=Field(pattern=r"^(?:[01][0-9]|2[0-3]):[0-5][0-9]$")
    quiet_end: str=Field(pattern=r"^(?:[01][0-9]|2[0-3]):[0-5][0-9]$")
    digest: Literal["once","twice","manual"]
    override_high: bool

    @model_validator(mode="after")
    def valid(self):
        try:
            ZoneInfo(self.timezone)
        except (ZoneInfoNotFoundError,ValueError):
            raise ValueError("Invalid timezone")
        if self.quiet_enabled and self.quiet_start==self.quiet_end:
            raise ValueError("Quiet hours must differ")
        return self


class Feedback(BaseModel):
    model_config=ConfigDict(extra="forbid",strict=True)
    value: Literal["suspicious","verified_by_user","dismissed"]


class Reminder(BaseModel):
    model_config=ConfigDict(extra="forbid",strict=True)
    minutes: Literal[30,60,120]


def router(store,alerts,credentials,personal_inbox):
    api=APIRouter(prefix="/alerts")
    @api.get("")
    def inbox(limit:int=Query(50,ge=1,le=100),offset:int=Query(0,ge=0,le=1000),authorization:str=Depends(credentials)):
        with store.transaction(read_only=True) as db:
            return personal_inbox.inbox(db,authenticate(db,authorization)["id"],limit,offset)
    @api.get("/summary")
    def summary(authorization:str=Depends(credentials)):
        with store.transaction(read_only=True) as db:
            return personal_inbox.summary(db,authenticate(db,authorization)["id"])
    @api.get("/page")
    def page(limit:int=Query(50,ge=1,le=100),offset:int=Query(0,ge=0,le=1000),authorization:str=Depends(credentials)):
        with store.transaction(read_only=True) as db:
            account = authenticate(db,authorization)["id"]
            return {"summary": personal_inbox.summary(db,account), "items": personal_inbox.inbox(db,account,limit,offset)}
    @api.get("/consent")
    def permission(authorization:str=Depends(credentials)):
        with store.transaction(read_only=True) as db:
            account=authenticate(db,authorization)["id"]
            return alerts.permission(db,account)
    @api.put("/consent")
    def consent(body:Consent,authorization:str=Depends(credentials)):
        with store.transaction() as db:
            return alerts.set_permission(db,authenticate(db,authorization)["id"],body.granted)
    @api.get("/preferences")
    def preferences(authorization:str=Depends(credentials)):
        with store.transaction(read_only=True) as db:
            return alerts.preferences(db,authenticate(db,authorization)["id"])
    @api.put("/preferences")
    def change_preferences(body:Preferences,authorization:str=Depends(credentials)):
        with store.transaction() as db:
            return alerts.set_preferences(db,authenticate(db,authorization)["id"],body.model_dump())
    @api.get("/{identifier}")
    def details(identifier:str,authorization:str=Depends(credentials)):
        with store.transaction(read_only=True) as db:
            return personal_inbox.details(db,authenticate(db,authorization)["id"],identifier)
    @api.post("/{identifier}/acknowledge")
    def acknowledge(identifier:str,authorization:str=Depends(credentials)):
        with store.transaction() as db:
            return personal_inbox.acknowledge(db,authenticate(db,authorization)["id"],identifier)
    @api.post("/{identifier}/feedback")
    def feedback(identifier:str,body:Feedback,authorization:str=Depends(credentials)):
        with store.transaction() as db:
            return alerts.feedback(db,authenticate(db,authorization)["id"],identifier,body.value)
    @api.post("/{identifier}/remind")
    def remind(identifier:str,body:Reminder,authorization:str=Depends(credentials)):
        with store.transaction() as db:
            return alerts.remind(db,authenticate(db,authorization)["id"],identifier,body.minutes)
    return api
