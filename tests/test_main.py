import asyncio
import logging
import re
import secrets

import pytest
from fastapi import Request, Response
from fastapi.testclient import TestClient

from app.main import app, cabeceras_seguras
from app.muestras import codigo_de_demostracion, huella_de_ficha_ficticia

client = TestClient(app)


# Pruebas originales del laboratorio

def test_list_modules():
    response = client.get("/modulos")
    assert response.status_code == 200
    assert [module["id"] for module in response.json()] == [1, 2]


def test_get_module_matches_catalog():
    response = client.get("/modulos/1")
    assert response.status_code == 200
    assert response.json() == client.get("/modulos").json()[0]


def test_missing_module():
    assert client.get("/modulos/99").status_code == 404


def test_invalid_module_id():
    assert client.get("/modulos/abc").status_code == 422


def test_offline_samples():
    assert len(huella_de_ficha_ficticia()) == 32
    assert 100000 <= codigo_de_demostracion() <= 999999


# Pruebas de disponibilidad

def test_inicio():
    response = client.get("/")
    assert response.status_code == 200
    assert response.json() == {
        "mensaje": "Aplicaciones Seguras UTP - CI/CD seguro"
    }


def test_head_inicio():
    response = client.head("/")
    assert response.status_code == 200


def test_health():
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


# Pruebas de cabeceras HTTP de seguridad

def test_cabeceras_seguras():
    response = client.get("/health")

    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["X-Frame-Options"] == "DENY"
    assert response.headers["Strict-Transport-Security"] == "max-age=31536000"
    assert response.headers["Content-Security-Policy"] == "default-src 'self'"


# Pruebas de Swagger y CSP

def test_documentacion_swagger():
    response = client.get("/docs")

    assert response.status_code == 200
    assert "Swagger UI" in response.text

    politica = response.headers["Content-Security-Policy"]

    assert "object-src 'none'" in politica
    assert "frame-ancestors 'none'" in politica

    coincidencia = re.search(r"'nonce-([^']+)'", politica)

    assert coincidencia is not None
    assert f'nonce="{coincidencia.group(1)}"' in response.text


# Pruebas de autenticacion y registros de seguridad

def test_login_fallido(caplog):
    usuario = "usuario-prueba"
    clave = secrets.token_urlsafe(16)

    with caplog.at_level(logging.WARNING, logger="seguridad"):
        response = client.post(
            "/login",
            json={
                "usuario": usuario,
                "contrasena": clave,
            },
        )

    assert response.status_code == 401
    assert response.json() == {"detail": "Credenciales inválidas"}
    assert "login_fallido ruta=/login estado=401" in caplog.messages
    assert usuario not in caplog.text
    assert clave not in caplog.text


def test_login_solicitud_invalida():
    response = client.post(
        "/login",
        json={"usuario": "usuario-prueba"},
    )

    assert response.status_code == 422
    assert response.json() == {
        "detail": "Solicitud de autenticación inválida"
    }


# Pruebas de registros ante errores HTTP

@pytest.mark.parametrize(
    "estado, mensaje",
    [
        (403, "acceso_denegado metodo=GET"),
        (500, "error_servidor estado=500"),
    ],
)
def test_registro_eventos_seguridad(estado, mensaje, caplog):
    request = Request({
        "type": "http",
        "method": "GET",
        "path": "/prueba",
    })

    async def responder(_request):
        return Response(status_code=estado)

    with caplog.at_level(logging.WARNING, logger="seguridad"):
        response = asyncio.run(
            cabeceras_seguras(request, responder)
        )

    assert response.status_code == estado
    assert mensaje in caplog.messages
    assert response.headers["X-Content-Type-Options"] == "nosniff"
