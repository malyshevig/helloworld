import json
from io import BytesIO
from typing import List

import httpx
import uvicorn

from fastapi.security import OAuth2PasswordRequestForm, OAuth2PasswordBearer
from starlette.requests import Request
from starlette.responses import FileResponse, Response, StreamingResponse
from urllib.parse import quote


import logging
from fastapi import HTTPException, UploadFile, File, Form, Depends

from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

import model
from jwt_middleware import FilteredJWTAuthMiddleware

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s [%(filename)s:%(lineno)d] %(message)s")
logger = logging.getLogger(__name__)

from fastapi import FastAPI
from contextlib import asynccontextmanager


app = FastAPI(title="Hwllo world API", version="0.1.0")

app.add_middleware(
    FilteredJWTAuthMiddleware,
    jwks_url="https://id.mosfilm.crazedns.ru/realms/hw/protocol/openid-connect/certs",
    audience="client",
    issuer="https://id.mosfilm.crazedns.ru/realms/hw",
    secured_prefix=["/api"]
)


# Пример простого middleware
@app.middleware("http")
async def log_requests(request: Request, call_next):
    logging.info(f"Пришел запрос: {request.method} {request.url}")
    response = await call_next(request)
    logging.info(f"Ответ: {response.status_code}")
    return response

@app.exception_handler(RequestValidationError)
async def validation_exception_handler(request, exc):
    logging.error(f"Ошибка валидации запроса: {exc}")
    return JSONResponse(
        status_code=422,
        content={
            "detail": exc.errors(),
            "body": exc.body
        },
    )

CLIENT_SECRET = None
KEYCLOAK_SERVER = "https://id.mosfilm.crazedns.ru"
REALM = "hw"
CLIENT_ID = "client"
JWKS_URL = f"{KEYCLOAK_SERVER}/realms/{REALM}/protocol/openid-connect/certs"
TOKEN_URL = f"{KEYCLOAK_SERVER}/realms/{REALM}/protocol/openid-connect/token"
ISSUER = f"{KEYCLOAK_SERVER}/realms/{REALM}"
AUDIENCE = "bs"  # или "bs", если настроили Keycloak

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/token")

@app.post("/token")
async def login(form_data: OAuth2PasswordRequestForm=Depends()):
    """
    Получение access_token по логину и паролю (OAuth2 password grant).
    """
    async with httpx.AsyncClient() as client:
        token_data = {
            "grant_type": "password",
            "client_id": "client",
            "username": form_data.username,
            "password": form_data.password,
        }
        if CLIENT_SECRET:
            token_data["client_secret"] = CLIENT_SECRET

        resp = await client.post(TOKEN_URL, data=token_data)
        if resp.status_code != 200:
            raise HTTPException(status_code=resp.status_code, detail=resp.json())
        return resp.json()


@app.get("/api/v1/user")
async def get_user(token: str = Depends(oauth2_scheme), request=Request):
    return JSONResponse(
        status_code=200,
        content={
            "user": f"{request.state.user}"
        },
    )




@app.get("/health")
async def get_health():
    return JSONResponse(
        status_code=200,
        content={
            "body": "Health is ok"
        },
    )




@app.get("/api/v1/hw", response_model=model.Hello)
async def get_authors_v1(token: str = Depends(oauth2_scheme), request:Request=None):
    return model.Hello(greeting=f"Hello {request.state.user}")




if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0",  port=9081, log_level="info")