import logging

import requests
from jose import jwt
from fastapi import HTTPException, Request
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import JSONResponse

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s [%(filename)s:%(lineno)d] %(message)s")
logger = logging.getLogger(__name__)

class FilteredJWTAuthMiddleware(BaseHTTPMiddleware):
    def __init__(self, app, jwks_url: str, audience: str, issuer: str, secured_prefix:list=[]):
        super().__init__(app)

        if not isinstance(secured_prefix,list):
            logger.error(f"FilteredJWTAuthMiddleware incorrect type of parameter secured_prefix, 'list' is expected {secured_prefix.__class__} is received")
            raise Exception('secured_prefix must be list')

        self.jwks_url = jwks_url
        self.audience = audience
        self.issuer = issuer
        self._jwks_keys = None
        self._secured_prefix = secured_prefix


    def _fetch_filtered_jwks(self):
        """Загружает и фильтрует ключи: только use=sig и alg=RS256."""
        resp = requests.get(self.jwks_url)
        resp.raise_for_status()
        jwks = resp.json()
        filtered_keys = [
            key for key in jwks.get("keys", [])
            if key.get("use") == "sig" and key.get("alg") == "RS256"
        ]
        return {"keys": filtered_keys}

    async def dispatch(self, request: Request, call_next):
        path = request.url.path
        secured = False

        for prf in self._secured_prefix:
            if  path.lower().startswith(prf.lower()):
                secured=True
                break

        if not secured:
            logger.info(f"path {path}")
            return await call_next(request)

        logger.info(f"checking token for  {path}")

        auth_header = request.headers.get("Authorization")
        if not auth_header or not auth_header.startswith("Bearer "):
            #raise HTTPException(status_code=401, detail="Missing or invalid token")
            return JSONResponse(status_code=401, content={"error": "Missing authorizaton header"})
        
        token = auth_header.split(" ")[1]
        
        try:
            # Загружаем JWKS (с кэшированием, можно обновлять по таймеру)
            if self._jwks_keys is None:
                self._jwks_keys = self._fetch_filtered_jwks()
            
            # Получаем kid из заголовка токена
            unverified_header = jwt.get_unverified_header(token)
            kid = unverified_header.get("kid")
            
            # Ищем ключ с таким kid среди отфильтрованных
            key_data = next(
                (k for k in self._jwks_keys["keys"] if k.get("kid") == kid),
                None
            )
            if not key_data:
                #raise HTTPException(status_code=401, detail="No matching key found")
                return JSONResponse(status_code=401, content={"error": "No matching key found"})

            # Проверяем токен
            payload = jwt.decode(
                token,
                key_data,
                algorithms=["RS256"],
                audience=self.audience,
                issuer=self.issuer
            )
            request.state.user = payload
        except Exception as e:
            #raise HTTPException(status_code=401, detail=f"Invalid token: {e}")
            return JSONResponse(status_code=401, content={"error": f"Invalid token: {e}"})

        return await call_next(request)