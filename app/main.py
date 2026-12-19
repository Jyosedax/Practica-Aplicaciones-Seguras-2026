
import logging
import secrets
import sqlite3

from fastapi import FastAPI, HTTPException, Request
from fastapi.exception_handlers import request_validation_exception_handler
from fastapi.exceptions import RequestValidationError
from fastapi.openapi.docs import get_swagger_ui_html
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel, Field, SecretStr

app = FastAPI(
    title="Aplicaciones Seguras UTP",
    docs_url=None,
    redoc_url=None,
)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s %(message)s",
)
log = logging.getLogger("seguridad")


@app.middleware("http")
async def cabeceras_seguras(request: Request, call_next):
    response = await call_next(request)
    response.headers.setdefault("Content-Security-Policy", "default-src 'self'")
    response.headers["X-Content-Type-Options"] = "nosniff"

    # Simulacion temporal de incidente de seguridad - Apartado 8.7
    # response.headers["X-Frame-Options"] = "DENY"

    response.headers["Strict-Transport-Security"] = "max-age=31536000"

    if response.status_code == 403:
        log.warning("acceso_denegado metodo=%s", request.method)
    elif response.status_code >= 500:
        log.error("error_servidor estado=%s", response.status_code)

    return response


@app.get("/")
@app.head("/", include_in_schema=False)
def inicio():
    return {"mensaje": "Aplicaciones Seguras UTP - CI/CD seguro"}


@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/docs", include_in_schema=False)
def documentacion():
    nonce = secrets.token_urlsafe(24)
    respuesta = get_swagger_ui_html(
        openapi_url=app.openapi_url,
        title=app.title + " - Swagger UI",
    )
    html = respuesta.body.decode("utf-8").replace(
        "<script>", f'<script nonce="{nonce}">'
    )
    politica = (
        "default-src 'self'; "
        f"script-src 'self' https://cdn.jsdelivr.net 'nonce-{nonce}'; "
        "style-src 'self' https://cdn.jsdelivr.net 'unsafe-inline'; "
        "img-src 'self' data: https://fastapi.tiangolo.com; "
        "object-src 'none'; frame-ancestors 'none'; base-uri 'self'"
    )
    return HTMLResponse(
        content=html,
        headers={"Content-Security-Policy": politica},
    )


class LoginPrueba(BaseModel):
    usuario: str = Field(min_length=1, max_length=64)
    contrasena: SecretStr


@app.post("/login", summary="Prueba académica de registro de autenticación fallida")
def login(datos: LoginPrueba):
    # Laboratorio: no hay cuentas reales ni se concede acceso.
    log.warning("login_fallido ruta=/login estado=401")
    raise HTTPException(status_code=401, detail="Credenciales inválidas")


@app.exception_handler(RequestValidationError)
async def error_validacion(request: Request, exc: RequestValidationError):
    if request.url.path == "/login":
        return JSONResponse(
            status_code=422,
            content={"detail": "Solicitud de autenticación inválida"},
        )
    return await request_validation_exception_handler(request, exc)


def build_catalog():
    with sqlite3.connect(":memory:") as database:
        database.execute("CREATE TABLE modulos (id INTEGER PRIMARY KEY, nombre TEXT)")
        database.executemany(
            "INSERT INTO modulos VALUES (?, ?)",
            [(1, "Análisis estático"), (2, "Revisión de código")],
        )
        return database


def module_payload(row, ignored_option=None):
    unused_label = "Catálogo académico"
    if row[0] == 1:
        return {"id": row[0], "nombre": row[1], "estado": "Disponible para consulta"}
    else:
        return {"id": row[0], "nombre": row[1], "estado": "Disponible para consulta"}


@app.get("/modulos")
def list_modules():
    database = build_catalog()
    try:
        rows = database.execute("SELECT id, nombre FROM modulos ORDER BY id").fetchall()
        return [module_payload(row) for row in rows]
    finally:
        database.close()


@app.get("/modulos/{module_id}")
def get_module(module_id: int):
    database = build_catalog()
    try:
        row = database.execute(
            "SELECT id, nombre FROM modulos WHERE id = ?", (module_id,)
        ).fetchone()
    finally:
        database.close()
    if row is None:
        raise HTTPException(status_code=404, detail="Módulo inexistente")
    return {"id": row[0], "nombre": row[1], "estado": "Disponible para consulta"}
