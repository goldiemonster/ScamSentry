import os
import secrets
from contextlib import asynccontextmanager
import sqlite3
import time
from typing import Literal
from fastapi import FastAPI, Depends, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field, ConfigDict, field_validator
from app.security import Store, authenticate, has_consent, record_consent, unauthorized
from app.limits import RequestLimits
from app.detection.engine import assess
from app.ingestion.gmail_fixture import GmailFixtureIngestion
from app.ingestion.gmail_fixture_api import router as gmail_fixture_router
from app.ingestion.service import Ingestion
from app.ingestion.scheduler import Scheduler
from app.providers.simulated import SimulatedProvider
from app.providers.base import TemporaryFailure
from app.alerts.service import Alerts
from app.alerts.api import router as alert_router
from app.alerts.inbox import PersonalInbox
from app.trusted_contacts.api import router as contact_router
from app.trusted_contacts.service import TrustedContacts


class Message(BaseModel):
    model_config = ConfigDict(extra="forbid")
    text: str = Field(min_length=1, max_length=10000)

    @field_validator("text")
    @classmethod
    def nonblank(cls, value):
        if not value.strip():
            raise ValueError("Blank message")
        return value


class Consent(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    granted: bool


class ScanConsent(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    scanning: bool
    processing: bool
    retain: bool = False


class SimCallback(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    state: str = Field(min_length=43, max_length=43)
    approved: bool
    scope: str = Field(max_length=100)


class SimControl(BaseModel):
    model_config = ConfigDict(extra="forbid")
    action: Literal["pause", "resume", "disconnect"]


class PermissionWithdrawal(BaseModel):
    model_config = ConfigDict(extra="forbid")
    permission: Literal["scanning", "processing", "retain"]


class SimFixture(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    fixture: int = Field(ge=0, le=2)


class SimNotification(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    account: str = Field(pattern=r"^[a-f0-9]{32}$")
    generation: int = Field(ge=1, le=2147483647)
    sequence: int = Field(ge=1, le=2147483647)
    timestamp: int = Field(ge=0, le=4102444800)
    nonce: str = Field(pattern=r"^[a-f0-9]{32}$")
    signature: str = Field(pattern=r"^[a-f0-9]{64}$")


def score_message(message):
    return assess(message.text)


def create_app(path=None, rate=60, clock=time.time, scheduler_interval=None):
    @asynccontextmanager
    async def lifespan(app):
        scheduler = app.state.scheduler
        if scheduler:
            scheduler.start()
        try:
            yield
        finally:
            if scheduler:
                scheduler.stop()

    app = FastAPI(title="ScamSentry", version="0.5.0", docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)
    app.state.store = Store(path or os.environ.get("SCAMSENTRY_DB", ".local/scamsentry.sqlite3"))
    app.state.ingestion = Ingestion(app.state.store, SimulatedProvider(app.state.store, clock), clock)
    app.state.alerts = Alerts(app.state.store, clock)
    app.state.contacts = TrustedContacts(app.state.store, app.state.alerts, clock)
    app.state.alerts.contacts = app.state.contacts
    app.state.ingestion.contacts = app.state.contacts
    app.state.ingestion.alerts = app.state.alerts
    app.state.gmail_fixtures = GmailFixtureIngestion(app.state.store, clock)
    app.state.scheduler = (Scheduler(app.state.ingestion, scheduler_interval, gmail_fixtures=app.state.gmail_fixtures)
                           if scheduler_interval is not None else None)
    app.add_middleware(CORSMiddleware, allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
                       allow_methods=["GET", "POST", "PUT", "DELETE"], allow_headers=["Content-Type", "Authorization"])
    app.add_middleware(RequestLimits, rate=rate)

    @app.exception_handler(RequestValidationError)
    async def invalid_request(request, exc):
        return JSONResponse({"detail": "Invalid request"}, status_code=422)

    @app.exception_handler(OSError)
    @app.exception_handler(sqlite3.Error)
    async def database_unavailable(request, exc):
        return JSONResponse({"detail": "Service unavailable"}, status_code=503)

    def credentials(request: Request):
        values = request.headers.getlist("authorization")
        if len(values) != 1:
            raise unauthorized()
        return values[0]

    personal_inbox = PersonalInbox(app.state.alerts, app.state.gmail_fixtures.worker.warnings)
    app.include_router(alert_router(app.state.store,app.state.alerts,credentials,personal_inbox))
    app.include_router(gmail_fixture_router(app.state.gmail_fixtures, credentials, app.state.scheduler))
    app.include_router(contact_router(app.state.store, app.state.contacts, credentials))

    @app.get("/health")
    def health():
        return {"status": "ok"}

    @app.get("/ready")
    def ready():
        with app.state.store.transaction(read_only=True) as db:
            db.execute("SELECT 1").fetchone()
        ing=app.state.ingestion
        if app.state.scheduler and (ing.last_cycle is None or clock()-ing.last_cycle>60 or not app.state.scheduler.thread.is_alive()):
            return JSONResponse({"status":"degraded"},status_code=503)
        return {"status":"ready","scheduler":"running" if app.state.scheduler else "disabled"}

    @app.get("/consent")
    def get_consent(authorization: str = Depends(credentials)):
        with app.state.store.transaction(read_only=True) as db:
            return {"granted": has_consent(authenticate(db, authorization))}

    @app.put("/consent")
    def set_consent(consent: Consent, authorization: str = Depends(credentials)):
        with app.state.store.transaction() as db:
            user = authenticate(db, authorization)
            record_consent(db, user, consent.granted)
            if not consent.granted:
                app.state.ingestion.stop(db, user['id'], 'revoked')
            return {"granted": consent.granted}

    @app.delete("/account")
    def delete_account(authorization: str = Depends(credentials)):
        with app.state.store.transaction() as db:
            user = authenticate(db, authorization)
            app.state.ingestion.provider.clear(user["id"], db)
            db.execute("DELETE FROM accounts WHERE id=?", (user["id"],))
            return {"deleted": True}

    @app.post("/analyze")
    def analyze(message: Message, authorization: str = Depends(credentials)):
        with app.state.store.transaction() as db:
            user = authenticate(db, authorization)
            if not has_consent(user):
                raise HTTPException(403, "Consent required")
            return score_message(message)

    @app.get("/simulation")
    def dashboard(authorization: str = Depends(credentials)):
        with app.state.store.transaction(read_only=True) as db:
            user = authenticate(db, authorization)
            return app.state.ingestion.dashboard(db, user["id"])

    @app.post("/simulation/permissions/withdraw")
    def withdraw(body: PermissionWithdrawal, authorization: str = Depends(credentials)):
        with app.state.store.transaction() as db:
            user=authenticate(db,authorization)
            app.state.ingestion.withdraw(db,user,body.permission)
            return app.state.ingestion.dashboard(db,user["id"])

    @app.post("/simulation/authorize")
    def begin(body: ScanConsent, authorization: str = Depends(credentials)):
        with app.state.store.transaction() as db:
            return app.state.ingestion.begin(db, authenticate(db, authorization),
                                             body.scanning, body.processing, body.retain)

    @app.post("/simulation/callback")
    def callback(body: SimCallback, authorization: str = Depends(credentials)):
        with app.state.store.transaction(read_only=True) as db:
            account = authenticate(db, authorization)["id"]
        if not app.state.ingestion.callback(account, body.state, body.approved, body.scope):
            raise HTTPException(400, "Simulated authorization rejected")
        return {"connected": True}

    @app.post("/simulation/control")
    def control(body: SimControl, authorization: str = Depends(credentials)):
        ingestion = app.state.ingestion
        if body.action == "resume":
            with app.state.store.transaction(read_only=True) as db:
                account = authenticate(db, authorization)["id"]
            ingestion.resume(account)
            with app.state.store.transaction(read_only=True) as db:
                user = authenticate(db, authorization)
                return ingestion.dashboard(db, user["id"])
        with app.state.store.transaction() as db:
            user = authenticate(db, authorization)
            ingestion.stop(db, user["id"], "paused" if body.action == "pause" else "disconnected")
            return ingestion.dashboard(db, user["id"])

    @app.post("/simulation/inject")
    def inject(body: SimFixture, authorization: str = Depends(credentials)):
        with app.state.store.transaction() as db:
            user = authenticate(db, authorization)
            if not app.state.ingestion.active(db, user["id"]):
                raise HTTPException(409, "Simulated connection is not active")
            try:
                sequence = app.state.ingestion.provider.inject(user["id"], body.fixture, db=db)
            except TemporaryFailure:
                raise HTTPException(429, "Synthetic mailbox limit reached")
            generation = app.state.ingestion.active(db, user["id"])["generation"]
            account = user["id"]
        # Simulate trusted provider delivery after commit; no credential exposed to browser.
        timestamp = int(clock())
        nonce = secrets.token_hex(16)
        signature = app.state.ingestion.sign_notification(account,generation,sequence,timestamp,nonce)
        if app.state.ingestion.notify(account,generation,sequence,timestamp,nonce,signature) and app.state.scheduler:
            app.state.scheduler.wake.set()
        return {"injected": True}

    @app.post("/simulation/notification")
    def notification(body: SimNotification):
        if not app.state.ingestion.notify(body.account,body.generation,body.sequence,body.timestamp,body.nonce,body.signature):
            raise HTTPException(401, "Simulated notification rejected")
        if app.state.scheduler:
            app.state.scheduler.wake.set()
        return {"accepted": True}

    @app.post("/simulation/tick")
    def tick(authorization: str = Depends(credentials)):
        with app.state.store.transaction(read_only=True) as db:
            account = authenticate(db, authorization)["id"]
        app.state.ingestion.synchronize(account)
        for _ in range(20):
            if not app.state.ingestion.work(account):
                break
        for _ in range(20):
            if not app.state.alerts.work(account):
                break
        app.state.alerts.reminders(account)
        app.state.ingestion.cleanup()
        with app.state.store.transaction(read_only=True) as db:
            authenticate(db, authorization)
            return app.state.ingestion.dashboard(db, account)

    return app


app = create_app(scheduler_interval=1.0)
