import json
import os
from urllib.parse import urlencode

from flask import Flask, redirect, session, jsonify, render_template
from werkzeug.middleware.proxy_fix import ProxyFix
from authlib.integrations.flask_client import OAuth
from authlib.integrations.base_client.errors import OAuthError
from authlib.jose import jwt
from config import Config

# =============================================================================
# APLICACIÓN
# =============================================================================
app = Flask(__name__)
app.config.from_object(Config)

# Detrás de Nginx + Tailscale Funnel: respetar X-Forwarded-*
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

ISSUER_PUBLIC = app.config["OIDC_ISSUER"]
ISSUER_INTERNAL = app.config["OIDC_ISSUER_INTERNAL"]

# =============================================================================
# CLIENTE OIDC (KEYCLOAK)
# - authorize_url: URL pública (la abre el navegador)
# - token y certs: red interna de Docker
# - issuer: URL pública, para validar el claim "iss" del ID token
# =============================================================================
oauth = OAuth(app)
oauth.register(
    name="keycloak",
    client_id=app.config["OIDC_CLIENT_ID"],
    client_secret=app.config["OIDC_CLIENT_SECRET"],
    issuer=ISSUER_PUBLIC,
    authorize_url=f"{ISSUER_PUBLIC}/protocol/openid-connect/auth",
    access_token_url=f"{ISSUER_INTERNAL}/protocol/openid-connect/token",
    jwks_uri=f"{ISSUER_INTERNAL}/protocol/openid-connect/certs",
    client_kwargs={
        "scope": "openid profile email",
        "code_challenge_method": "S256",  # PKCE
    },
)

# =============================================================================
# ROLES
# =============================================================================
ROLES_VALIDOS = ("ROL_ADMIN", "ROL_ANALISTA", "ROL_AUDITOR", "ROL_USUARIO")

DESCRIPCION_ACCESO = {
    "ROL_ADMIN": "Acceso total de Administrador",
    "ROL_ANALISTA": "Acceso de Analista de Incidentes",
    "ROL_AUDITOR": "Acceso de Auditor (solo lectura)",
    "ROL_USUARIO": "Acceso de Usuario (solo casos propios)",
}


def extraer_roles(access_token):
    """Lee los roles del access token validando firma, issuer y expiración."""
    jwks = oauth.keycloak.fetch_jwk_set()
    claims = jwt.decode(
        access_token,
        jwks,
        claims_options={"iss": {"essential": True, "value": ISSUER_PUBLIC}},
    )
    claims.validate()
    todos = claims.get("realm_access", {}).get("roles", [])
    return [r for r in todos if r in ROLES_VALIDOS]


def rol_principal(roles):
    for r in ROLES_VALIDOS:  # orden de prioridad
        if r in roles:
            return r
    return "SIN ROL"


# =============================================================================
# INTERFAZ
# =============================================================================
@app.route("/")
def home():
    return render_template("index.html")


@app.route("/portal")
def portal():
    # Deny-by-default
    if "user" not in session:
        return redirect("/")

    usuario = session["user"]
    roles = usuario.get("roles", [])
    rol = rol_principal(roles)
    acceso = DESCRIPCION_ACCESO.get(rol, "Sin rol asignado")

    return render_template(
        "portal.html", usuario=usuario, roles=roles, rol=rol, acceso=acceso
    )


# =============================================================================
# AUTENTICACIÓN (OIDC)
# =============================================================================
@app.route("/login")
def login():
    return oauth.keycloak.authorize_redirect(app.config["OIDC_REDIRECT_URI"])


@app.route("/authorize")
def authorize():
    try:
        token = oauth.keycloak.authorize_access_token()
        info = token.get("userinfo") or {}
        roles = extraer_roles(token["access_token"])
    except OAuthError as e:
        app.logger.warning("Error OAuth en el callback: %s", e)
        session.clear()
        return redirect("/")
    except Exception as e:
        app.logger.exception("Error validando el login: %s", e)
        session.clear()
        return redirect("/")

    # Cookie de sesión pequeña: solo lo necesario, sin tokens
    session.clear()
    session["user"] = {
        "preferred_username": info.get("preferred_username"),
        "name": info.get("name") or info.get("preferred_username"),
        "email": info.get("email"),
        "roles": roles,
    }
    return redirect("/portal")


@app.route("/logout")
def logout():
    """Cierra la sesión local y la sesión SSO de Keycloak."""
    session.clear()
    params = urlencode(
        {
            "client_id": app.config["OIDC_CLIENT_ID"],
            "post_logout_redirect_uri": app.config["OIDC_POST_LOGOUT_URI"],
        }
    )
    return redirect(f"{ISSUER_PUBLIC}/protocol/openid-connect/logout?{params}")


# =============================================================================
# API PROTEGIDA (RBAC + control por propiedad)
# =============================================================================
@app.route("/api/casos")
def api_casos():
    if "user" not in session:
        return jsonify({"error": "No autorizado. Debes iniciar sesión."}), 401

    usuario = session["user"]
    roles = usuario.get("roles", [])
    username = usuario.get("preferred_username")

    ruta_datos = os.path.join(os.path.dirname(__file__), "datos.json")
    try:
        with open(ruta_datos, "r", encoding="utf-8") as f:
            todos = json.load(f)
    except FileNotFoundError:
        return jsonify({"error": "Error interno: no se encontró la base de datos."}), 500

    if "ROL_ADMIN" in roles or "ROL_ANALISTA" in roles:
        return jsonify(
            {"acceso": "Total (Analista/Admin)", "total_casos": len(todos), "casos": todos}
        )

    if "ROL_AUDITOR" in roles:
        return jsonify(
            {"acceso": "Solo lectura (Auditor)", "total_casos": len(todos), "casos": todos}
        )

    if "ROL_USUARIO" in roles:
        mis_casos = [c for c in todos if c.get("creador") == username]
        return jsonify(
            {
                "acceso": "Limitado (solo casos propios)",
                "total_casos": len(mis_casos),
                "casos": mis_casos,
            }
        )

    return jsonify({"error": "Acceso denegado. Tu rol no tiene permisos suficientes."}), 403


if __name__ == "__main__":
    # Solo desarrollo local; en el contenedor se usa gunicorn
    app.run(host="0.0.0.0", port=5000, debug=False)