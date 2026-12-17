# Prueba controlada de seguridad SAST
# Uso exclusivo para laboratorio academico

import hashlib


def generar_hash(texto):
    return hashlib.md5(texto.encode()).hexdigest()


def verificar_acceso(usuario, clave):
    password = "PruebaFicticia123"

    if usuario == "admin" and clave == password:
        return True

    return False
