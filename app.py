import os
import re
import hmac
import secrets
import sqlite3
from urllib.parse import urlparse
from functools import wraps
from flask import (
    Flask, request, render_template_string, redirect,
    url_for, session, jsonify, abort, g
)
from werkzeug.security import generate_password_hash, check_password_hash
from prometheus_flask_exporter import PrometheusMetrics

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", secrets.token_hex(32))
API_KEY_PAGOS = os.environ.get("API_KEY_PAGOS", "not_configured_in_env")

app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    DEBUG=False,
    PROPAGATE_EXCEPTIONS=False
)

metrics = PrometheusMetrics(app)
DB_PATH = "tiendasegura.db"


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(exception):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("DROP TABLE IF EXISTS usuarios")
    c.execute("DROP TABLE IF EXISTS productos")
    c.execute("DROP TABLE IF EXISTS comentarios")

    c.execute("""
        CREATE TABLE usuarios (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            usuario TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            rol TEXT NOT NULL,
            email TEXT NOT NULL,
            rut TEXT NOT NULL,
            tarjeta_enmascarada TEXT NOT NULL
        )
    """)
    c.execute("""
        CREATE TABLE productos (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            nombre TEXT NOT NULL,
            precio INTEGER NOT NULL,
            stock INTEGER NOT NULL
        )
    """)
    c.execute("""
        CREATE TABLE comentarios (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            autor TEXT NOT NULL,
            texto TEXT NOT NULL
        )
    """)

    usuarios_iniciales = [
        ("admin", generate_password_hash("AdminSegura2026!"), "admin", "admin@tiendasegura.cl", "11.111.111-1", "****-****-****-4444"),
        ("carito", generate_password_hash("Carito2026!"), "cliente", "carito@tiendasegura.cl", "18.456.789-2", "****-****-****-1234"),
        ("juan", generate_password_hash("Juan2026!"), "cliente", "juan@tiendasegura.cl", "16.789.123-K", "****-****-****-5678"),
    ]
    c.executemany(
        "INSERT INTO usuarios (usuario, password_hash, rol, email, rut, tarjeta_enmascarada) VALUES (?, ?, ?, ?, ?, ?)",
        usuarios_iniciales
    )

    productos_iniciales = [
        ("Notebook Pro 15", 899990, 12),
        ("Teclado Mecánico RGB", 59990, 35),
        ("Monitor 27 Pulgadas 4K", 349990, 8),
        ("Audífonos Noise Cancelling", 129990, 20),
    ]
    c.executemany("INSERT INTO productos (nombre, precio, stock) VALUES (?, ?, ?)", productos_iniciales)
    c.execute("INSERT INTO comentarios (autor, texto) VALUES (?, ?)", ("Cliente Verificado", "Excelente servicio y despacho rápido."))

    conn.commit()
    conn.close()


@app.before_request
def generar_y_validar_csrf():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_hex(24)

    if request.method == "POST":
        token_sesion = session.get("csrf_token", "")
        token_form = request.form.get("csrf_token", "")
        if not token_sesion or not hmac.compare_digest(token_sesion, token_form):
            abort(403, description="Token CSRF inválido o ausente.")


@app.after_request
def aplicar_cabeceras_seguridad(response):
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
    )
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    response.headers["Cross-Origin-Embedder-Policy"] = "require-corp"
    response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
    response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
    response.headers["Server"] = "TiendaSegura"
    return response


def login_requerido(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if "user_id" not in session:
            return redirect(url_for("login"))
        return f(*args, **kwargs)
    return decorated


def admin_requerido(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if session.get("rol") != "admin":
            abort(403)
        return f(*args, **kwargs)
    return decorated


BASE_TEMPLATE = """
<!doctype html>
<html lang="es">
<head>
  <meta charset="utf-8">
  <title>TiendaSegura - Portal Protegido</title>
  <style>
    body { font-family: Arial, sans-serif; margin: 2rem; background: #f4f6f8; color: #222; }
    nav a { margin-right: 1rem; text-decoration: none; color: #0056b3; font-weight: bold; }
    .card { background: #fff; padding: 1.5rem; border-radius: 6px; box-shadow: 0 2px 4px rgba(0,0,0,.1); margin-top: 1rem; }
    input, textarea, select { padding: 0.5rem; margin: 0.3rem 0; width: 100%; max-width: 400px; display: block; }
    button { padding: 0.6rem 1.2rem; background: #0056b3; color: #fff; border: none; border-radius: 4px; cursor: pointer; }
    .alert { color: #b00020; font-weight: bold; }
  </style>
</head>
<body>
  <nav>
    <a href="/">Inicio</a>
    <a href="/buscar">Buscar</a>
    <a href="/comentarios">Comentarios</a>
    <a href="/preferencias">Preferencias</a>
    <a href="/diagnostico">Diagnóstico</a>
    <a href="/vista-previa">Vista Previa</a>
    {% if session.get('user_id') %}
      <a href="/perfil">Mi Perfil</a>
      {% if session.get('rol') == 'admin' %}
        <a href="/admin/usuarios">Admin Usuarios</a>
      {% endif %}
      <a href="/logout">Cerrar Sesión</a>
    {% else %}
      <a href="/login">Iniciar Sesión</a>
    {% endif %}
  </nav>
  <div class="card">
    {{ contenido | safe }}
  </div>
</body>
</html>
"""


def render_page(inner_html, **context):
    context["csrf_token"] = session.get("csrf_token", "")
    rendered_inner = render_template_string(inner_html, **context)
    return render_template_string(BASE_TEMPLATE, contenido=rendered_inner)


@app.route("/")
def index():
    db = get_db()
    productos = db.execute("SELECT id, nombre, precio, stock FROM productos").fetchall()
    html = """
    <h1>Catálogo TiendaSegura</h1>
    <ul>
      {% for p in productos %}
        <li><strong>{{ p['nombre'] }}</strong> - ${{ p['precio'] }} (Stock: {{ p['stock'] }})</li>
      {% endfor %}
    </ul>
    """
    return render_page(html, productos=productos)


@app.route("/health")
def health():
    return jsonify({"status": "ok"}), 200


@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    if request.method == "POST":
        usuario = request.form.get("usuario", "").strip()
        password = request.form.get("password", "")
        db = get_db()
        user = db.execute("SELECT * FROM usuarios WHERE usuario = ?", (usuario,)).fetchone()
        if user and check_password_hash(user["password_hash"], password):
            session.clear()
            session["csrf_token"] = secrets.token_hex(24)
            session["user_id"] = user["id"]
            session["usuario"] = user["usuario"]
            session["rol"] = user["rol"]
            return redirect(url_for("perfil"))
        error = "Credenciales inválidas."

    html = """
    <h2>Iniciar Sesión</h2>
    {% if error %}<p class="alert">{{ error }}</p>{% endif %}
    <form method="post">
      <input type="hidden" name="csrf_token" value="{{ csrf_token }}">
      <label>Usuario:</label>
      <input type="text" name="usuario" required>
      <label>Contraseña:</label>
      <input type="password" name="password" required>
      <button type="submit">Ingresar</button>
    </form>
    """
    return render_page(html, error=error), (401 if error else 200)


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("index"))


@app.route("/perfil")
@login_requerido
def perfil():
    db = get_db()
    user = db.execute(
        "SELECT id, usuario, rol, email, rut, tarjeta_enmascarada FROM usuarios WHERE id = ?",
        (session["user_id"],)
    ).fetchone()
    if not user:
        abort(404)
    html = """
    <h2>Perfil de {{ user['usuario'] }}</h2>
    <p><strong>Rol:</strong> {{ user['rol'] }}</p>
    <p><strong>Email:</strong> {{ user['email'] }}</p>
    <p><strong>RUT:</strong> {{ user['rut'] }}</p>
    <p><strong>Tarjeta:</strong> {{ user['tarjeta_enmascarada'] }}</p>
    """
    return render_page(html, user=user)


@app.route("/admin/usuarios")
@login_requerido
@admin_requerido
def admin_usuarios():
    db = get_db()
    usuarios = db.execute("SELECT id, usuario, rol, email, rut FROM usuarios").fetchall()
    html = """
    <h2>Panel de Administración - Usuarios</h2>
    <ul>
      {% for u in usuarios %}
        <li>{{ u['usuario'] }} ({{ u['rol'] }}) - {{ u['email'] }} - {{ u['rut'] }}</li>
      {% endfor %}
    </ul>
    """
    return render_page(html, usuarios=usuarios)


@app.route("/buscar")
def buscar():
    q = request.args.get("q", "").strip()
    db = get_db()
    resultados = []
    if q:
        resultados = db.execute(
            "SELECT nombre, precio, stock FROM productos WHERE nombre LIKE ?",
            (f"%{q}%",)
        ).fetchall()
    html = """
    <h2>Buscar Productos</h2>
    <form method="get">
      <input type="text" name="q" value="{{ q }}" placeholder="Nombre del producto...">
      <button type="submit">Buscar</button>
    </form>
    {% if q %}
      <p>Resultados para: <strong>{{ q }}</strong></p>
      <ul>
        {% for r in resultados %}
          <li>{{ r['nombre'] }} - ${{ r['precio'] }}</li>
        {% else %}
          <li>No se encontraron productos.</li>
        {% endfor %}
      </ul>
    {% endif %}
    """
    return render_page(html, q=q, resultados=resultados)


@app.route("/comentarios", methods=["GET", "POST"])
def comentarios():
    db = get_db()
    if request.method == "POST":
        autor = request.form.get("autor", "Anónimo").strip()[:50]
        texto = request.form.get("texto", "").strip()[:300]
        if autor and texto:
            db.execute("INSERT INTO comentarios (autor, texto) VALUES (?, ?)", (autor, texto))
            db.commit()
        return redirect(url_for("comentarios"))

    lista = db.execute("SELECT autor, texto FROM comentarios ORDER BY id DESC").fetchall()
    html = """
    <h2>Comentarios de Clientes</h2>
    <form method="post">
      <input type="hidden" name="csrf_token" value="{{ csrf_token }}">
      <label>Nombre:</label>
      <input type="text" name="autor" required>
      <label>Comentario:</label>
      <textarea name="texto" required></textarea>
      <button type="submit">Publicar</button>
    </form>
    <hr>
    {% for c in lista %}
      <p><strong>{{ c['autor'] }}:</strong> {{ c['texto'] }}</p>
    {% endfor %}
    """
    return render_page(html, lista=lista)


@app.route("/preferencias", methods=["GET", "POST"])
def preferencias():
    mensaje = None
    if request.method == "POST":
        tema = request.form.get("tema", "claro")
        if tema in ("claro", "oscuro"):
            session["tema"] = tema
            mensaje = f"Preferencia actualizada a modo {tema}."
    tema_actual = session.get("tema", "claro")
    html = """
    <h2>Preferencias de Visualización</h2>
    {% if mensaje %}<p><strong>{{ mensaje }}</strong></p>{% endif %}
    <form method="post">
      <input type="hidden" name="csrf_token" value="{{ csrf_token }}">
      <select name="tema">
        <option value="claro" {% if tema_actual == 'claro' %}selected{% endif %}>Claro</option>
        <option value="oscuro" {% if tema_actual == 'oscuro' %}selected{% endif %}>Oscuro</option>
      </select>
      <button type="submit">Guardar</button>
    </form>
    """
    return render_page(html, mensaje=mensaje, tema_actual=tema_actual)


@app.route("/diagnostico")
def diagnostico():
    host = request.args.get("host", "").strip()
    resultado = None
    if host:
        if re.match(r"^[a-zA-Z0-9.-]{1,64}$", host):
            resultado = f"Verificación segura completada para el destino validado: {host}"
        else:
            resultado = "Formato de host inválido. Solo se permiten caracteres alfanuméricos, puntos y guiones."
    html = """
    <h2>Diagnóstico de Conectividad</h2>
    <form method="get">
      <input type="text" name="host" value="{{ host }}" placeholder="ejemplo.cl">
      <button type="submit">Verificar</button>
    </form>
    {% if resultado %}<p>{{ resultado }}</p>{% endif %}
    """
    return render_page(html, host=host, resultado=resultado)


@app.route("/vista-previa")
def vista_previa():
    url = request.args.get("url", "").strip()
    estado = None
    dominios_permitidos = {"tiendasegura.cl", "www.tiendasegura.cl"}
    if url:
        parsed = urlparse(url)
        if parsed.scheme == "https" and parsed.hostname in dominios_permitidos:
            estado = f"URL verificada dentro de la lista blanca: {url}"
        else:
            estado = "URL rechazada: solo se permiten enlaces HTTPS hacia dominios autorizados."
    html = """
    <h2>Vista Previa de Enlace Externo</h2>
    <form method="get">
      <input type="text" name="url" value="{{ url }}" placeholder="https://tiendasegura.cl">
      <button type="submit">Validar URL</button>
    </form>
    {% if estado %}<p>{{ estado }}</p>{% endif %}
    """
    return render_page(html, url=url, estado=estado)


@app.errorhandler(403)
def forbidden(e):
    return render_page("<h2>403 - Acceso Denegado</h2><p>No tienes permisos o el token CSRF es inválido.</p>"), 403


@app.errorhandler(404)
def not_found(e):
    return render_page("<h2>404 - Recurso no encontrado</h2>"), 404


@app.errorhandler(500)
def internal_error(e):
    return render_page("<h2>500 - Error interno controlado</h2><p>Ocurrió un problema procesando la solicitud.</p>"), 500


init_db()

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=False)