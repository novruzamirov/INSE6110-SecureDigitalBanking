"""Secure Digital Banking API — run with: uvicorn app.main:app --reload"""

from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from . import config
from .database import init_db
from .pki import init_keystore
from .routers import accounts, auth, public, transfers


@asynccontextmanager
async def lifespan(_: FastAPI):
    init_keystore()
    init_db()
    yield


app = FastAPI(title="Secure Digital Banking API", version="1.0.0", lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=config.CORS_ORIGINS,
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type"],
)


@app.middleware("http")
async def security_headers(request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Cache-Control"] = "no-store"
    return response


for r in (public.router, auth.router, accounts.router, transfers.router):
    app.include_router(r)
