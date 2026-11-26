import os
from dotenv import load_dotenv

load_dotenv()


def _required(name):
    value = os.getenv(name)
    if not value:
        raise RuntimeError(f"Falta la variable de entorno obligatoria: {name}")
    return value.strip()


class Config:
    SECRET_KEY = _required("FLASK_SECRET_KEY")

    # Host público (Tailscale Funnel), sin https://
    PUBLIC_HOST = _required("PUBLIC_HOST")
    PUBLIC_URL = f"https://{PUBLIC_HOST}"
    REALM = os.getenv("KEYCLOAK_REALM", "proyecto-accesos").strip()

    # OpenID Connect
    OIDC_CLIENT_ID = _required("OIDC_CLIENT_ID")
    OIDC_CLIENT_SECRET = _required("OIDC_CLIENT_SECRET")

    # URL pública: la abre el navegador y es el "iss" de los tokens
    OIDC_ISSUER = f"{PUBLIC_URL}/realms/{REALM}"
    # URL interna: llamadas servidor a servidor por la red de Docker
    OIDC_ISSUER_INTERNAL = f"http://keycloak:8080/realms/{REALM}"

    OIDC_REDIRECT_URI = f"{PUBLIC_URL}/authorize"
    OIDC_POST_LOGOUT_URI = f"{PUBLIC_URL}/"

    # Cookies de sesión (el sitio se sirve siempre por HTTPS)
    PREFERRED_URL_SCHEME = "https"
    SESSION_COOKIE_SECURE = True
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"