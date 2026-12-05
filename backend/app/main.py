import os
import sqlite3
from fastapi import FastAPI, Depends, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field, ConfigDict, field_validator
from app.security import Store, authenticate, has_consent, record_consent, unauthorized
from app.limits import RequestLimits
from app.detection.engine import assess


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


def score_message(message):
    return assess(message.text)


def create_app(path=None, rate=60):
    app = FastAPI(title="ScamSentry", version="0.3.0", docs_url=None, redoc_url=None, openapi_url=None)
    app.state.store = Store(path or os.environ.get("SCAMSENTRY_DB", ".local/scamsentry.sqlite3"))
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

    @app.get("/health")
    def health():
        return {"status": "ok"}

    @app.get("/consent")
    def get_consent(authorization: str = Depends(credentials)):
        with app.state.store.transaction() as db:
            return {"granted": has_consent(authenticate(db, authorization))}

    @app.put("/consent")
    def set_consent(consent: Consent, authorization: str = Depends(credentials)):
        with app.state.store.transaction() as db:
            user = authenticate(db, authorization)
            record_consent(db, user, consent.granted)
            return {"granted": consent.granted}

    @app.delete("/account")
    def delete_account(authorization: str = Depends(credentials)):
        with app.state.store.transaction() as db:
            user = authenticate(db, authorization)
            db.execute("DELETE FROM accounts WHERE id=?", (user["id"],))
            return {"deleted": True}

    @app.post("/analyze")
    def analyze(message: Message, authorization: str = Depends(credentials)):
        with app.state.store.transaction() as db:
            user = authenticate(db, authorization)
            if not has_consent(user):
                raise HTTPException(403, "Consent required")
            return score_message(message)

    return app


app = create_app()
