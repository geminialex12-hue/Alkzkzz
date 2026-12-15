"""Сеанс: сервер. Прячет ключи API, кеширует данные, регистрация, избранное, видео из media/."""
import hashlib, hmac, json, os, pathlib, re, secrets, sqlite3, time
from collections import defaultdict

import httpx, jwt
from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

ROOT = pathlib.Path(__file__).resolve().parent.parent
load_dotenv(ROOT / ".env")
SECRET = os.getenv("SECRET_KEY", "e25c7b8b-bd93-4a67-98f3-847aaaee7a20")
KP_KEY, TMDB_KEY = os.getenv("KP_API_KEY", ""), os.getenv("TMDB_API_KEY", "")
SECURE = os.getenv("COOKIE_SECURE", "0") == "1"
if len(SECRET) < 32:
    raise SystemExit("Задайте SECRET_KEY (32+ символов) в файле .env")

MEDIA = ROOT / "media"; MEDIA.mkdir(exist_ok=True)
DB = ROOT / "data" / "seans.db"; DB.parent.mkdir(exist_ok=True)

def db():
    c = sqlite3.connect(DB); c.row_factory = sqlite3.Row; return c

with db() as c:
    c.execute("create table if not exists users(email text primary key, salt blob, hash blob, fav text default '[]', pos text default '{}')")

app = FastAPI(docs_url=None, redoc_url=None)

@app.middleware("http")
async def headers(req: Request, call_next):
    r = await call_next(req)
    r.headers.update({"X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Referrer-Policy": "same-origin"})
    return r

# ---------- пользователи ----------
tries = defaultdict(list)
def limit(ip):
    now = time.time(); tries[ip] = [t for t in tries[ip] if now - t < 60]
    if len(tries[ip]) >= 8: raise HTTPException(429, "Слишком много попыток. Подождите минуту.")
    tries[ip].append(now)

def hp(pw, salt): return hashlib.scrypt(pw.encode(), salt=salt, n=2**14, r=8, p=1)

def login_cookie(res: Response, email):
    t = jwt.encode({"sub": email, "exp": int(time.time()) + 30 * 86400}, SECRET, "HS256")
    res.set_cookie("t", t, httponly=True, samesite="lax", secure=SECURE, max_age=30 * 86400)

def current(req: Request):
    try: return jwt.decode(req.cookies.get("t", ""), SECRET, ["HS256"])["sub"]
    except jwt.PyJWTError: raise HTTPException(401, "Нужен вход")

class Cred(BaseModel):
    email: str; password: str

@app.post("/api/register")
def register(c: Cred, req: Request, res: Response):
    limit(req.client.host); e = c.email.strip().lower()
    if len(e) > 200 or not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", e): raise HTTPException(400, "Некорректная почта")
    if not 8 <= len(c.password) <= 200: raise HTTPException(400, "Пароль должен быть от 8 символов")
    salt = secrets.token_bytes(16)
    try:
        with db() as d: d.execute("insert into users(email,salt,hash) values(?,?,?)", (e, salt, hp(c.password, salt)))
    except sqlite3.IntegrityError: raise HTTPException(409, "Эта почта уже зарегистрирована")
    login_cookie(res, e); return {"ok": True}

@app.post("/api/login")
def login(c: Cred, req: Request, res: Response):
    limit(req.client.host); e = c.email.strip().lower()
    with db() as d: u = d.execute("select * from users where email=?", (e,)).fetchone()
    if not u or not hmac.compare_digest(u["hash"], hp(c.password, u["salt"])): raise HTTPException(401, "Неверная почта или пароль")
    login_cookie(res, e); return {"ok": True}

@app.post("/api/logout")
def logout(res: Response):
    res.delete_cookie("t"); return {"ok": True}

@app.get("/api/me")
def me(req: Request):
    e = current(req)
    with db() as d: u = d.execute("select fav,pos from users where email=?", (e,)).fetchone()
    return {"email": e, "fav": json.loads(u["fav"]), "pos": json.loads(u["pos"])}

@app.put("/api/fav")
def put_fav(items: list[str], req: Request):
    e = current(req)
    if len(items) > 500 or any(len(x) > 200 for x in items): raise HTTPException(400, "Слишком много")
    with db() as d: d.execute("update users set fav=? where email=?", (json.dumps(items), e))
    return {"ok": True}

class Pos(BaseModel):
    k: str; t: float

@app.put("/api/pos")
def put_pos(p: Pos, req: Request):
    e = current(req)
    if len(p.k) > 40: raise HTTPException(400, "Некорректный ключ")
    with db() as d:
        pos = json.loads(d.execute("select pos from users where email=?", (e,)).fetchone()["pos"])
        if len(pos) < 2000 or p.k in pos: pos[p.k] = p.t
        d.execute("update users set pos=? where email=?", (json.dumps(pos), e))
    return {"ok": True}

# ---------- каталог: прокси к TMDB и Кинопоиску с кешем ----------
cache = {}
async def fetch(base, path, params, headers, ttl=6 * 3600):
    k = (base, path, tuple(sorted(params.items())))
    if k in cache and time.time() - cache[k][0] < ttl: return cache[k][1]
    async with httpx.AsyncClient(timeout=15) as cl:
        try: r = await cl.get(f"{base}/{path}", params=params, headers=headers)
        except httpx.HTTPError: raise HTTPException(502, "Источник данных недоступен")
    if r.status_code != 200: raise HTTPException(r.status_code if r.status_code in (401, 402, 404, 429) else 502, "Источник данных ответил ошибкой")
    if len(cache) > 2000: cache.clear()
    cache[k] = (time.time(), r.json()); return cache[k][1]

@app.get("/api/config")
def config(): return {"tmdb": bool(TMDB_KEY), "kp": bool(KP_KEY)}

@app.get("/api/kp/{path:path}")
async def kp(path: str, req: Request):
    if not KP_KEY: raise HTTPException(503, "KP_API_KEY не задан")
    if ".." in path or not path.startswith(("api/v2.2/films", "api/v2.1/films/search-by-keyword", "api/v1/staff")): raise HTTPException(404)
    return await fetch("https://kinopoiskapiunofficial.tech", path, dict(req.query_params), {"X-API-KEY": KP_KEY})

@app.get("/api/tmdb/{path:path}")
async def tmdb(path: str, req: Request):
    if not TMDB_KEY: raise HTTPException(503, "TMDB_API_KEY не задан")
    if ".." in path or not path.startswith(("trending/", "tv/", "movie/", "search/")): raise HTTPException(404)
    return await fetch("https://api.themoviedb.org/3", path, {"language": "ru-RU", **req.query_params, "api_key": TMDB_KEY}, {})

# ---------- видео из вашей папки media/ ----------
@app.get("/api/sources")
def sources():
    return {f.stem: f"/media/{f.name}" for f in MEDIA.iterdir()
            if re.fullmatch(r"(kp|tmdb)-\d+\.(mp4|webm|m3u8)", f.name)}

app.mount("/media", StaticFiles(directory=MEDIA))
app.mount("/", StaticFiles(directory=ROOT / "static", html=True))
