"""Doc Studio — FastAPI backend for creative, lander, video and ad-ops tools."""
import asyncio
import io
import math
import os
import uuid
import zipfile

import numpy as np
from colorthief import ColorThief
from scipy import ndimage
from skimage import filters as skfilters
from fastapi import FastAPI, File, Form, HTTPException, UploadFile
from fastapi.responses import FileResponse, HTMLResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from PIL import Image, ImageDraw, ImageFont, ImageOps

app = FastAPI(title="Doc Studio")

import hashlib
import hmac
import json as _json
import os as _os
import time as _time

APP_KEY = _os.environ.get("APP_KEY", "")  # if set, enables auth gate
SESSION_COOKIE = "ds_session"

# Public paths that must stay reachable without auth (ads, landing, health)
PUBLIC_PREFIXES = ("/go/", "/api/ab/", "/api/health")
PUBLIC_PATHS = {"/", "/login", "/favicon.ico"}


def _session_token() -> str:
    return hmac.new(APP_KEY.encode(), b"docstudio-session", hashlib.sha256).hexdigest()


def _is_public(path: str) -> bool:
    if path in PUBLIC_PATHS:
        return True
    return any(path.startswith(p) for p in PUBLIC_PREFIXES)


# Simple in-memory rate limit for mutating API calls
_RATE = {}
RATE_LIMIT = int(_os.environ.get("RATE_LIMIT", "120"))  # requests/min per IP


@app.middleware("http")
async def gate_middleware(request, call_next):
    path = request.url.path
    # Rate limit POST/PUT/DELETE on /api (skip public ad endpoints)
    if request.method in ("POST", "PUT", "DELETE") and path.startswith("/api/") \
            and not _is_public(path) and RATE_LIMIT > 0:
        ip = request.client.host if request.client else "?"
        now = _time.time()
        bucket = [t for t in _RATE.get(ip, []) if now - t < 60]
        if len(bucket) >= RATE_LIMIT:
            from fastapi.responses import JSONResponse
            return JSONResponse({"detail": "Rate limit exceeded"}, status_code=429)
        bucket.append(now)
        _RATE[ip] = bucket
    # Auth gate
    if APP_KEY and not _is_public(path):
        cookie = request.cookies.get(SESSION_COOKIE, "")
        if not hmac.compare_digest(cookie, _session_token()):
            if path.startswith("/api/"):
                from fastapi.responses import JSONResponse
                return JSONResponse({"detail": "Unauthorized"}, status_code=401)
            from fastapi.responses import RedirectResponse
            return RedirectResponse("/login", status_code=302)
    return await call_next(request)


LOGIN_HTML = """<!DOCTYPE html><html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Doc Studio — Login</title>
<style>body{font-family:system-ui;background:#0f1117;color:#e6e8ee;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0}
form{background:#171a23;border:1px solid #262a36;border-radius:12px;padding:32px;width:320px}
h1{font-size:20px;margin-bottom:16px}input{width:100%;padding:10px;border-radius:8px;border:1px solid #2a2e3b;background:#0f1117;color:#e6e8ee;margin-bottom:14px;box-sizing:border-box}
button{width:100%;padding:11px;background:#4f6ef7;color:#fff;border:none;border-radius:8px;font-weight:600;cursor:pointer}
.err{color:#f87171;font-size:13px;margin-bottom:10px}</style></head><body>
<form method="post" action="/login">
<h1>Doc Studio</h1>
__ERR__<input type="password" name="key" placeholder="Access key" autofocus required>
<button type="submit">Enter</button></form></body></html>"""


def _login_html(error: str = "") -> str:
    err = f'<div class="err">{error}</div>' if error else ""
    return LOGIN_HTML.replace("__ERR__", err)


@app.get("/login")
async def login_page(error: str = ""):
    from fastapi.responses import HTMLResponse
    return HTMLResponse(_login_html(error))


@app.post("/login")
async def login_submit(key: str = Form("")):
    from fastapi.responses import HTMLResponse, RedirectResponse
    if APP_KEY and hmac.compare_digest(key, APP_KEY):
        resp = RedirectResponse("/app.html", status_code=302)
        resp.set_cookie(SESSION_COOKIE, _session_token(), httponly=True,
                        samesite="lax", max_age=60 * 60 * 24 * 30)
        return resp
    return HTMLResponse(_login_html("Wrong key"), status_code=401)


@app.get("/api/health")
async def health():
    return {"status": "ok", "time": _time.time()}


# ---------------- Audit Trail ----------------

import time


def _ensure_audit_table(conn):
    conn.execute("""CREATE TABLE IF NOT EXISTS audit_log(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ts REAL NOT NULL,
        method TEXT NOT NULL,
        path TEXT NOT NULL,
        status INTEGER DEFAULT 0,
        client TEXT DEFAULT '',
        detail TEXT DEFAULT ''
    )""")


@app.middleware("http")
async def audit_middleware(request, call_next):
    start = time.time()
    response = await call_next(request)
    path = request.url.path
    if path.startswith("/api/") and request.method != "GET" or path in ("/api/perf", "/api/links", "/api/accounts", "/api/ab"):
        try:
            conn = db()
            _ensure_audit_table(conn)
            conn.execute(
                "INSERT INTO audit_log(ts,method,path,status,client) VALUES(?,?,?,?,?)",
                (start, request.method, path, response.status_code,
                 request.client.host if request.client else ""))
            conn.commit()
            conn.close()
        except Exception:
            pass
    return response


@app.get("/api/audit")
async def audit_list(limit: int = 100):
    conn = db()
    _ensure_audit_table(conn)
    rows = conn.execute(
        "SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (min(limit, 500),)).fetchall()
    conn.close()
    import datetime
    return {"entries": [{
        "id": r["id"],
        "time": datetime.datetime.fromtimestamp(r["ts"]).strftime("%Y-%m-%d %H:%M:%S"),
        "method": r["method"], "path": r["path"],
        "status": r["status"], "client": r["client"],
    } for r in rows]}


@app.delete("/api/audit")
async def audit_clear():
    conn = db()
    _ensure_audit_table(conn)
    conn.execute("DELETE FROM audit_log")
    conn.commit()
    conn.close()
    return {"cleared": True}

UPLOAD_DIR = os.path.join(os.path.dirname(__file__), "uploads")
os.makedirs(UPLOAD_DIR, exist_ok=True)

ALLOWED_FORMATS = {"PNG": "PNG", "JPEG": "JPEG", "WEBP": "WEBP"}
FONT_CANDIDATES = [
    "C:/Windows/Fonts/arial.ttf",
    "C:/Windows/Fonts/arialbd.ttf",
    "C:/Windows/Fonts/segoeui.ttf",
    "C:/Windows/Fonts/calibri.ttf",
    "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
]


def get_font(size: int, bold: bool = False) -> ImageFont.FreeTypeFont:
    candidates = [p for p in FONT_CANDIDATES if os.path.exists(p)]
    bold_paths = [p for p in candidates if "bd" in p.lower() or "bold" in p.lower()]
    if bold and bold_paths:
        candidates = bold_paths + candidates
    path = candidates[0] if candidates else None
    try:
        return ImageFont.truetype(path, size) if path else ImageFont.load_default()
    except Exception:
        return ImageFont.load_default()


async def read_image(file: UploadFile) -> Image.Image:
    data = await file.read()
    try:
        img = Image.open(io.BytesIO(data))
        img.load()
        return img.convert("RGB")
    except Exception:
        raise HTTPException(400, "Invalid image file")


def image_response(img: Image.Image, fmt: str = "PNG", quality: int = 90) -> StreamingResponse:
    buf = io.BytesIO()
    if fmt == "JPEG":
        img.save(buf, "JPEG", quality=quality)
    elif fmt == "WEBP":
        img.save(buf, "WEBP", quality=quality)
    else:
        img.save(buf, "PNG")
    buf.seek(0)
    media = {"PNG": "image/png", "JPEG": "image/jpeg", "WEBP": "image/webp"}[fmt]
    ext = {"PNG": "png", "JPEG": "jpg", "WEBP": "webp"}[fmt]
    return StreamingResponse(buf, media_type=media, headers={
        "Content-Disposition": f'attachment; filename="creative-{uuid.uuid4().hex[:8]}.{ext}"'
    })


# ---------------- Image Editor ----------------

@app.post("/api/image/resize")
async def resize_image(
    file: UploadFile = File(...),
    width: int = Form(...),
    height: int = Form(...),
    mode: str = Form("fit"),  # fit | stretch | cover
    fmt: str = Form("PNG"),
    quality: int = Form(90),
):
    img = await read_image(file)
    fmt = fmt.upper()
    if fmt not in ALLOWED_FORMATS:
        raise HTTPException(400, "Format must be PNG, JPEG or WEBP")
    w, h = max(1, width), max(1, height)
    if mode == "stretch":
        out = img.resize((w, h), Image.LANCZOS)
    elif mode == "cover":
        out = ImageOps.fit(img, (w, h), Image.LANCZOS)
    else:  # fit — keep aspect ratio, pad with white
        out = ImageOps.contain(img, (w, h), Image.LANCZOS)
        canvas = Image.new("RGB", (w, h), "white")
        canvas.paste(out, ((w - out.width) // 2, (h - out.height) // 2))
        out = canvas
    return image_response(out, fmt, quality)


@app.post("/api/image/crop")
async def crop_image(
    file: UploadFile = File(...),
    x: int = Form(0),
    y: int = Form(0),
    width: int = Form(...),
    height: int = Form(...),
    fmt: str = Form("PNG"),
    quality: int = Form(90),
):
    img = await read_image(file)
    fmt = fmt.upper()
    if fmt not in ALLOWED_FORMATS:
        raise HTTPException(400, "Format must be PNG, JPEG or WEBP")
    w, h = img.size
    x = max(0, min(x, w - 1))
    y = max(0, min(y, h - 1))
    width = max(1, min(width, w - x))
    height = max(1, min(height, h - y))
    out = img.crop((x, y, x + width, y + height))
    return image_response(out, fmt, quality)


@app.post("/api/image/convert")
async def convert_image(
    file: UploadFile = File(...),
    fmt: str = Form("WEBP"),
    quality: int = Form(85),
    max_width: int = Form(0),  # 0 = no resize
):
    img = await read_image(file)
    fmt = fmt.upper()
    if fmt not in ALLOWED_FORMATS:
        raise HTTPException(400, "Format must be PNG, JPEG or WEBP")
    if max_width and img.width > max_width:
        ratio = max_width / img.width
        img = img.resize((max_width, int(img.height * ratio)), Image.LANCZOS)
    return image_response(img, fmt, quality)


# ---------------- Poster / Banner Maker ----------------

PRESETS = {
    # name: (width, height)
    "instagram-post": (1080, 1080),
    "instagram-story": (1080, 1920),
    "facebook-post": (1200, 630),
    "twitter-header": (1500, 500),
    "youtube-thumbnail": (1280, 720),
    "a4-poster": (2480, 3508),
    "letter-poster": (2550, 3300),
    "custom": (0, 0),
}

GRADIENTS = {
    "sunset": [("#ff7e5f", "#feb47b")],
    "ocean": [("#2193b0", "#6dd5ed")],
    "forest": [("#134e5e", "#71b280")],
    "midnight": [("#232526", "#414345")],
    "berry": [("#8e2de2", "#4a00e0")],
    "ember": [("#f12711", "#f5af19")],
    "mono": [("#232526", "#414345")],
    "custom": [],
}


def hex_to_rgb(h: str):
    h = h.lstrip("#")
    if len(h) == 3:  # expand #rgb → #rrggbb
        h = "".join(c * 2 for c in h)
    if len(h) != 6:
        raise HTTPException(400, "Colors must be hex like #ff8800")
    return tuple(int(h[i:i + 2], 16) for i in (0, 2, 4))


def make_background(w: int, h: int, style: str, c1: str, c2: str) -> Image.Image:
    stops = GRADIENTS.get(style, GRADIENTS["custom"]) if style in GRADIENTS else []
    if style == "custom" or style not in GRADIENTS or not stops:
        stops = [(c1, c2)]
    base = Image.new("RGB", (w, h))
    px = base.load()
    (r1, g1, b1), (r2, g2, b2) = hex_to_rgb(stops[0][0]), hex_to_rgb(stops[0][1])
    for y in range(h):
        t = y / max(1, h - 1)
        r = int(r1 + (r2 - r1) * t)
        g = int(g1 + (g2 - g1) * t)
        b = int(b1 + (b2 - b1) * t)
        for x in range(w):
            px[x, y] = (r, g, b)
    return base


def wrap_text(draw, text, font, max_width):
    words = text.split()
    lines, line = [], ""
    for word in words:
        trial = f"{line} {word}".strip()
        if draw.textlength(trial, font=font) <= max_width or not line:
            line = trial
        else:
            lines.append(line)
            line = word
    if line:
        lines.append(line)
    return lines


def render_poster_image(w, h, title, subtitle, gradient, color1, color2,
                        title_color, align, user_img=None, image_position="background"):
    img = make_background(w, h, gradient, color1, color2)

    if user_img is not None:
        if image_position == "top":
            top_h = int(h * 0.45)
            photo = ImageOps.fit(user_img, (w, top_h), Image.LANCZOS)
            img.paste(photo, (0, 0))
        else:
            faded = ImageOps.fit(user_img, (w, h), Image.LANCZOS)
            faded = faded.convert("RGBA")
            overlay = Image.new("RGBA", (w, h), hex_to_rgb(color1) + (90,))
            faded = Image.alpha_composite(faded, overlay).convert("RGB")
            img = faded

    draw = ImageDraw.Draw(img)
    tc = hex_to_rgb(title_color)
    margin = int(w * 0.08)
    max_text_w = w - 2 * margin

    title_font_size = int(w * 0.09)
    title_font = get_font(title_font_size, bold=True)
    sub_font = get_font(int(w * 0.035))

    title_lines = wrap_text(draw, title, title_font, max_text_w)
    sub_lines = wrap_text(draw, subtitle, sub_font, max_text_w) if subtitle else []

    line_h_t = int(title_font_size * 1.15)
    line_h_s = int(w * 0.045)
    block_h = len(title_lines) * line_h_t + (len(sub_lines) * line_h_s + int(w * 0.03) if sub_lines else 0)

    if user_img is not None and image_position == "top":
        y = int(h * 0.45) + (int(h * 0.55) - block_h) // 2
    else:
        y = (h - block_h) // 2

    anchor_x = margin if align == "left" else w // 2
    for line in title_lines:
        bbox = draw.textbbox((0, 0), line, font=title_font)
        tw = bbox[2] - bbox[0]
        tx = anchor_x if align == "left" else anchor_x - tw // 2
        draw.text((tx, y), line, font=title_font, fill=tc)
        y += line_h_t
    if sub_lines:
        y += int(w * 0.03)
        for line in sub_lines:
            bbox = draw.textbbox((0, 0), line, font=sub_font)
            tw = bbox[2] - bbox[0]
            tx = anchor_x if align == "left" else anchor_x - tw // 2
            draw.text((tx, y), line, font=sub_font, fill=tc)
            y += line_h_s
    return img


@app.post("/api/poster")
async def make_poster(
    title: str = Form(...),
    subtitle: str = Form(""),
    preset: str = Form("instagram-post"),
    custom_width: int = Form(0),
    custom_height: int = Form(0),
    gradient: str = Form("ocean"),
    color1: str = Form("#2193b0"),
    color2: str = Form("#6dd5ed"),
    title_color: str = Form("#ffffff"),
    align: str = Form("center"),  # center | left
    image: UploadFile | None = File(None),
    image_position: str = Form("background"),  # background | top
    fmt: str = Form("PNG"),
):
    if preset in PRESETS and preset != "custom":
        w, h = PRESETS[preset]
    elif custom_width > 0 and custom_height > 0:
        w, h = custom_width, custom_height
    else:
        raise HTTPException(400, "Pick a preset or provide custom size")
    w = min(w, 4000)
    h = min(h, 6000)

    user_img = await read_image(image) if image is not None else None
    img = render_poster_image(w, h, title, subtitle, gradient, color1, color2,
                              title_color, align, user_img, image_position)

    fmt = fmt.upper()
    if fmt not in ALLOWED_FORMATS:
        fmt = "PNG"
    return image_response(img, fmt)


# ---------------- Thumbnail / OG Maker ----------------

@app.post("/api/thumbnail")
async def make_thumbnail(
    title: str = Form(...),
    subtitle: str = Form(""),
    preset: str = Form("youtube-thumbnail"),  # youtube-thumbnail | og-image | twitter-card
    gradient: str = Form("ember"),
    color1: str = Form("#f12711"),
    color2: str = Form("#f5af19"),
    title_color: str = Form("#ffffff"),
    bg_image: UploadFile | None = File(None),
    image_overlay: float = Form(0.55),  # 0-1 darkness of overlay
    smart_crop: bool = Form(False),  # use saliency focal point for auto-crop
    fmt: str = Form("PNG"),
):
    sizes = {
        "youtube-thumbnail": (1280, 720),
        "og-image": (1200, 630),
        "twitter-card": (1200, 675),
    }
    w, h = sizes.get(preset, sizes["youtube-thumbnail"])

    if bg_image is not None:
        src = await read_image(bg_image)
        if smart_crop:
            src = smart_crop_to_aspect(src, w / h)
        img = ImageOps.fit(src, (w, h), Image.LANCZOS).convert("RGBA")
        dark = Image.new("RGBA", (w, h), (0, 0, 0, int(255 * max(0, min(1, image_overlay)))))
        img = Image.alpha_composite(img, dark).convert("RGB")
    else:
        img = make_background(w, h, gradient, color1, color2)

    draw = ImageDraw.Draw(img)
    tc = hex_to_rgb(title_color)
    margin = int(w * 0.06)
    max_w = w - 2 * margin

    # Big bold title, auto-shrink to fit
    size = int(w * 0.11)
    while size > 20:
        font = get_font(size, bold=True)
        lines = wrap_text(draw, title, font, max_w)
        if len(lines) <= 3:
            break
        size = int(size * 0.9)
    line_h = int(size * 1.1)

    total_h = len(lines) * line_h
    if subtitle:
        sub_font = get_font(int(size * 0.45))
        sub_lines = wrap_text(draw, subtitle, sub_font, max_w)
        total_h += len(sub_lines) * int(size * 0.55) + int(size * 0.4)
    else:
        sub_lines = []

    y = (h - total_h) // 2
    anchor_x = w // 2
    for line in lines:
        bbox = draw.textbbox((0, 0), line, font=font)
        tw = bbox[2] - bbox[0]
        # subtle shadow for readability
        draw.text((anchor_x - tw // 2 + 3, y + 3), line, font=font, fill=(0, 0, 0))
        draw.text((anchor_x - tw // 2, y), line, font=font, fill=tc)
        y += line_h
    if sub_lines:
        y += int(size * 0.4)
        for line in sub_lines:
            bbox = draw.textbbox((0, 0), line, font=sub_font)
            tw = bbox[2] - bbox[0]
            draw.text((anchor_x - tw // 2 + 2, y + 2), line, font=sub_font, fill=(0, 0, 0))
            draw.text((anchor_x - tw // 2, y), line, font=sub_font, fill=tc)
            y += int(size * 0.55)

    fmt = fmt.upper()
    if fmt not in ALLOWED_FORMATS:
        fmt = "PNG"
    return image_response(img, fmt)


# ---------------- ML / CV Analysis ----------------

def saliency_map(img: Image.Image) -> np.ndarray:
    """Spectral-residual saliency (Hou & Zhang) via FFT."""
    gray = np.asarray(img.convert("L"), dtype=np.float64)
    gray = (gray - gray.mean()) / (gray.std() + 1e-8)
    F = np.fft.fft2(gray)
    log_amp = np.log(np.abs(F) + 1e-8)
    phase = np.angle(F)
    local_avg = ndimage.uniform_filter(log_amp, size=3)
    residual = log_amp - local_avg
    sal = np.abs(np.fft.ifft2(np.exp(residual) * np.exp(1j * phase))) ** 2
    sal = sal / (sal.max() + 1e-8)
    return sal


def focal_point(img: Image.Image) -> tuple[float, float]:
    """Centroid of the most salient region, normalized 0-1."""
    sal = saliency_map(img)
    # weight top saliency pixels
    thresh = np.percentile(sal, 90)
    mask = sal * (sal >= thresh)
    total = mask.sum()
    if total <= 0:
        return 0.5, 0.5
    ys, xs = np.mgrid[0:sal.shape[0], 0:sal.shape[1]]
    cx = float((mask * xs).sum() / total / sal.shape[1])
    cy = float((mask * ys).sum() / total / sal.shape[0])
    return cx, cy


def smart_crop_to_aspect(img: Image.Image, target_aspect: float) -> Image.Image:
    """Crop image to target aspect ratio centered on the salient focal point."""
    w, h = img.size
    cur = w / h
    if abs(cur - target_aspect) < 0.01:
        return img
    cx, cy = focal_point(img)
    if cur > target_aspect:  # too wide → crop width
        new_w = int(h * target_aspect)
        x0 = int(cx * w - new_w / 2)
        x0 = max(0, min(x0, w - new_w))
        return img.crop((x0, 0, x0 + new_w, h))
    else:  # too tall → crop height
        new_h = int(w / target_aspect)
        y0 = int(cy * h - new_h / 2)
        y0 = max(0, min(y0, h - new_h))
        return img.crop((0, y0, w, y0 + new_h))


def image_metrics(img: Image.Image) -> dict:
    rgb = np.asarray(img.convert("RGB"), dtype=np.float64)
    gray = np.asarray(img.convert("L"), dtype=np.float64)
    blur = float(skfilters.laplace(gray).var())
    brightness = float(gray.mean() / 255)
    # colorfulness (Hasler-Süsstrunk simplified)
    rg = rgb[:, :, 0] - rgb[:, :, 1]
    yb = 0.5 * (rgb[:, :, 0] + rgb[:, :, 1]) - rgb[:, :, 2]
    colorfulness = float(np.sqrt(rg.std() ** 2 + yb.std() ** 2)
                         + 0.3 * np.sqrt(rg.mean() ** 2 + yb.mean() ** 2))
    cx, cy = focal_point(img)
    return {
        "width": img.width, "height": img.height,
        "aspect": round(img.width / img.height, 3),
        "blur_score": round(blur, 2),
        "brightness": round(brightness, 3),
        "colorfulness": round(colorfulness, 1),
        "focal_point": {"x": round(cx, 3), "y": round(cy, 3)},
    }


def suggest_text_color(img: Image.Image) -> str:
    """Pick black or white based on luminance where text typically sits (lower half)."""
    gray = np.asarray(img.convert("L"), dtype=np.float64)
    region = gray[int(gray.shape[0] * 0.55):, :]
    lum = region.mean() / 255
    return "#111111" if lum > 0.55 else "#ffffff"


@app.post("/api/analyze")
async def analyze_image(file: UploadFile = File(...), target_aspect: float = Form(0)):
    img = await read_image(file)
    metrics = image_metrics(img)
    result = {**metrics, "suggested_text_color": suggest_text_color(img)}
    if target_aspect > 0:
        cx, cy = focal_point(img)
        w, h = img.size
        cur = w / h
        if cur > target_aspect:
            nw = int(h * target_aspect)
            x0 = max(0, min(int(cx * w - nw / 2), w - nw))
            result["suggested_crop"] = {"x": x0, "y": 0, "width": nw, "height": h}
        else:
            nh = int(w / target_aspect)
            y0 = max(0, min(int(cy * h - nh / 2), h - nh))
            result["suggested_crop"] = {"x": 0, "y": y0, "width": w, "height": nh}
    return result


# ---------------- Hugging Face free-tier integrations ----------------

# HF Inference Providers — api-inference.huggingface.co was retired; the
# hf-inference provider is now served through the router (needs HF_TOKEN).
HF_API = "https://router.huggingface.co/hf-inference"
BG_MODELS = ["briaai/RMBG-1.4", "Xenova/modnet"]


def hf_headers(extra: dict | None = None) -> dict:
    headers = dict(extra or {})
    token = os.environ.get("HF_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


@app.post("/api/ml/remove-background")
async def remove_background(file: UploadFile = File(...)):
    """Background removal via Hugging Face Inference API (free tier).
    Set HF_TOKEN env var for higher rate limits — get a free token at huggingface.co/settings/tokens."""
    import urllib.request
    import urllib.error

    data = await file.read()
    ctype = file.content_type or "image/png"
    last_err = None
    for model in BG_MODELS:
        try:
            req = urllib.request.Request(
                f"{HF_API}/models/{model}",
                data=data,
                headers=hf_headers({"Content-Type": ctype}),
                method="POST")
            resp = await asyncio.to_thread(urllib.request.urlopen, req, timeout=90)
            with resp:
                out = resp.read()
            if not out or out[:4] not in (b"\x89PNG", b"\xff\xd8\xff", b"RIFF"):
                raise ValueError("non-image response")
            buf = io.BytesIO(out)
            buf.seek(0)
            return StreamingResponse(buf, media_type="image/png", headers={
                "Content-Disposition": f'attachment; filename="nobg-{uuid.uuid4().hex[:8]}.png"'
            })
        except Exception as e:
            last_err = e
            continue
    raise HTTPException(502, f"Background removal unavailable: {last_err}. "
                             "Set HF_TOKEN (free at huggingface.co) or retry later — free tier is rate-limited.")


HF_CAPTION_MODEL = "Salesforce/blip-image-captioning-base"
HF_SENTIMENT_MODEL = "cardiffnlp/twitter-roberta-base-sentiment-latest"


def hf_post(model: str, payload, ctype: str = "application/json", timeout: int = 60):
    import json
    import urllib.request
    if isinstance(payload, (dict, list)):
        payload = json.dumps(payload).encode()
        ctype = "application/json"
    req = urllib.request.Request(
        f"{HF_API}/models/{model}",
        data=payload,
        headers=hf_headers({"Content-Type": ctype}),
        method="POST")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read())


@app.post("/api/ml/caption")
async def caption_image(file: UploadFile = File(...)):
    """Image captioning via BLIP (HF free tier) — useful for auto-filling ad copy."""
    data = await file.read()
    try:
        result = await asyncio.to_thread(
            hf_post, HF_CAPTION_MODEL, data,
            ctype=file.content_type or "image/png", timeout=90)
        if isinstance(result, list) and result:
            return {"caption": result[0].get("generated_text", "")}
        return {"caption": ""}
    except Exception as e:
        raise HTTPException(502, f"Captioning unavailable: {e}. Set HF_TOKEN or retry later.")


@app.post("/api/ml/score-headlines")
async def score_headlines(headlines: str = Form(...)):
    """Sentiment-score ad headlines via CardiffNLP RoBERTa (HF free tier).
    Accepts newline-separated headlines; returns label + confidence per line."""
    lines = [l.strip() for l in headlines.replace(",", "\n").split("\n") if l.strip()][:20]
    if not lines:
        raise HTTPException(400, "No headlines provided")
    try:
        result = await asyncio.to_thread(
            hf_post, HF_SENTIMENT_MODEL, {"inputs": lines}, timeout=90)
        # result is list of lists of {label, score}
        scores = []
        for item in result:
            if isinstance(item, list) and item:
                best = max(item, key=lambda x: x.get("score", 0))
                scores.append({"label": best.get("label", ""),
                               "score": round(best.get("score", 0), 3)})
            else:
                scores.append({"label": "", "score": 0})
        return {"scores": scores}
    except Exception as e:
        raise HTTPException(502, f"Scoring unavailable: {e}. Set HF_TOKEN or retry later.")


@app.post("/api/copy/generate")
async def generate_copy(
    product: str = Form(...),
    audience: str = Form(""),
    tone: str = Form("energetic"),  # energetic | professional | playful | urgent
    count: int = Form(8),
):
    """Headline variations — uses an OpenAI-compatible LLM if LLM_API_KEY is set,
    otherwise falls back to server-side template generation."""
    import json
    import os
    import urllib.request

    count = max(1, min(count, 20))
    api_key = os.environ.get("LLM_API_KEY")
    base = os.environ.get("LLM_BASE_URL", "https://api.openai.com/v1").rstrip("/")
    model = os.environ.get("LLM_MODEL", "gpt-4o-mini")
    # Free fallback: Hugging Face router (OpenAI-compatible) with HF_TOKEN
    if not api_key and os.environ.get("HF_TOKEN"):
        api_key = os.environ["HF_TOKEN"]
        base = "https://router.huggingface.co/v1"
        model = os.environ.get("LLM_MODEL", "mistralai/Mistral-7B-Instruct-v0.3")
    headlines = []
    used_llm = False

    if api_key:
        prompt = (
            f"Write {count} short ad headlines (max 8 words each) for: {product}. "
            f"Audience: {audience or 'general consumers'}. Tone: {tone}. "
            "Return only a JSON array of strings, no numbering or commentary."
        )
        try:
            req = urllib.request.Request(
                f"{base}/chat/completions",
                data=json.dumps({
                    "model": model,
                    "messages": [{"role": "user", "content": prompt}],
                    "temperature": 0.9,
                }).encode(),
                headers={"Content-Type": "application/json",
                         "Authorization": f"Bearer {api_key}"},
                method="POST")
            resp = await asyncio.to_thread(urllib.request.urlopen, req, timeout=30)
            with resp:
                body = json.loads(resp.read())
            text = body["choices"][0]["message"]["content"]
            parsed = json.loads(text[text.index("["):text.rindex("]") + 1])
            headlines = [str(h).strip() for h in parsed if str(h).strip()][:count]
            used_llm = True
        except Exception:
            headlines = []

    if not headlines:
        hooks = {
            "energetic": ["{p} — this changes everything", "Introducing {p}", "{p}: built for people who move fast"],
            "professional": ["{p} — trusted by teams that deliver", "The smarter way to {p}", "{p}, engineered for results"],
            "playful": ["{p} (yes, really)", "{p} — warn your calendar", "Okay but have you tried {p}?"],
            "urgent": ["{p} — offer ends soon", "Last chance: {p}", "{p} before it's gone"],
        }.get(tone, [])
        import itertools
        variants = [h.format(p=product) for h in hooks]
        # pad with numbered variants to reach count
        i = 1
        while len(variants) < count:
            variants.append(f"{product} idea #{i}")
            i += 1
        headlines = variants[:count]

    # Best-effort sentiment scoring via HF (free tier)
    sentiments = [None] * len(headlines)
    if os.environ.get("HF_TOKEN") and headlines:
        try:
            result = await asyncio.to_thread(
                hf_post, HF_SENTIMENT_MODEL, {"inputs": headlines}, timeout=60)
            for i, item in enumerate(result):
                if isinstance(item, list) and item:
                    best = max(item, key=lambda x: x.get("score", 0))
                    sentiments[i] = {"label": best.get("label", ""),
                                     "score": round(best.get("score", 0), 3)}
        except Exception:
            pass

    return {"headlines": headlines, "source": "llm" if used_llm else "templates",
            "sentiment": sentiments}


# ---------------- Ad Compliance Validator ----------------

# Prohibited / restricted terms by category. Rule-based policy checker —
# flags risky copy so creatives stay compliant with platform review.
POLICY_RULES = [
    {
        "category": "Gambling / betting",
        "severity": "prohibited",
        "platforms": ["meta", "tiktok", "google"],
        "terms": ["bet", "betting", "casino", "poker", "roulette", "blackjack",
                  "slot machine", "jackpot", "gamble", "gambling", "sportsbook",
                  "odds", "wager", "lottery", "bingo"],
        "note": "Gambling ads require written platform authorization; casual mentions still risk rejection.",
    },
    {
        "category": "Crypto / financial",
        "severity": "restricted",
        "platforms": ["meta", "tiktok"],
        "terms": ["crypto", "bitcoin", "ethereum", "forex", "binary options",
                  "get rich", "guaranteed returns", "double your money",
                  "risk-free investment", "passive income"],
        "note": "Financial products need verification and licensing disclosures.",
    },
    {
        "category": "Health / weight loss claims",
        "severity": "restricted",
        "platforms": ["meta", "tiktok", "google"],
        "terms": ["lose weight", "weight loss", "burn fat", "miracle cure",
                  "cure", "detox", "before and after", "guaranteed results",
                  "no side effects", "doctor approved"],
        "note": "Health claims require substantiation; before/after imagery is restricted.",
    },
    {
        "category": "Misleading / absolute claims",
        "severity": "review",
        "platforms": ["meta", "tiktok", "google"],
        "terms": ["#1", "number one", "best ever", "guaranteed", "100%",
                  "risk-free", "no risk", "miracle", "secret", "act now",
                  "limited time only", "free money"],
        "note": "Superlatives and urgency tactics trigger manual review.",
    },
    {
        "category": "Personal attributes",
        "severity": "prohibited",
        "platforms": ["meta"],
        "terms": ["are you", "do you suffer", "your anxiety", "your depression",
                  "you have", "are you struggling", "sick of"],
        "note": "Meta prohibits implying knowledge of personal attributes/health conditions.",
    },
    {
        "category": "Adult / sexual",
        "severity": "prohibited",
        "platforms": ["meta", "tiktok", "google"],
        "terms": ["sex", "porn", "nude", "naked", "onlyfans", "escort",
                  "hookup", "nsfw"],
        "note": "Adult content is prohibited across these platforms.",
    },
    {
        "category": "Weapons / drugs",
        "severity": "prohibited",
        "platforms": ["meta", "tiktok", "google"],
        "terms": ["gun", "firearm", "ammunition", "cocaine", "heroin",
                  "marijuana", "weed", "cannabis", "mdma", "vape", "cigarette"],
        "note": "Weapons and recreational drugs are prohibited.",
    },
    {
        "category": "Shock / harmful",
        "severity": "prohibited",
        "platforms": ["meta", "tiktok", "google", "taboola", "outbrain", "mgid", "revcontent"],
        "terms": ["suicide", "kill yourself", "self-harm", "terrorist",
                  "behead", "murder"],
        "note": "Violence and self-harm content is prohibited everywhere.",
    },
]

# Platform spec requirements: (min_w, max_w, min_h, max_h, formats, max_size_mb)
PLATFORM_SPECS = {
    "meta-feed":      {"name": "Meta Feed", "w": [600, 1080], "h": [600, 1350], "formats": ["PNG", "JPEG"], "max_mb": 30},
    "meta-story":     {"name": "Meta Story/Reel", "w": [1080, 1080], "h": [1920, 1920], "formats": ["PNG", "JPEG", "MP4"], "max_mb": 30},
    "meta-og":        {"name": "Meta Link Preview (OG)", "w": [1200, 1200], "h": [630, 630], "formats": ["PNG", "JPEG"], "max_mb": 8},
    "tiktok":         {"name": "TikTok", "w": [540, 1920], "h": [960, 1920], "formats": ["PNG", "JPEG", "MP4"], "max_mb": 500},
    "google-display": {"name": "Google Display", "w": [300, 1600], "h": [250, 1000], "formats": ["PNG", "JPEG", "GIF"], "max_mb": 5},
    "taboola":        {"name": "Taboola", "w": [1200, 1200], "h": [628, 800], "formats": ["PNG", "JPEG"], "max_mb": 5},
    "outbrain":       {"name": "Outbrain", "w": [1200, 1200], "h": [628, 800], "formats": ["PNG", "JPEG"], "max_mb": 5},
    "mgid":           {"name": "MGID", "w": [1200, 1200], "h": [628, 800], "formats": ["PNG", "JPEG"], "max_mb": 5},
    "revcontent":     {"name": "Revcontent", "w": [1200, 1200], "h": [628, 800], "formats": ["PNG", "JPEG"], "max_mb": 5},
}


def _word_boundary_match(text_lower: str, term: str) -> bool:
    """Match term on word boundaries to avoid 'bet' inside 'better'."""
    import re
    return re.search(r"(?<!\w)" + re.escape(term.lower()) + r"(?!\w)", text_lower) is not None


@app.post("/api/validate/copy")
async def validate_copy(
    ad_text: str = Form(..., alias="copy"),
    platform: str = Form("all"),  # all | meta | tiktok | google | taboola | outbrain | mgid | revcontent
):
    result = _policy_scan(ad_text, platform)
    return {"score": result["score"], "verdict": result["verdict"],
            "flags": result["flags"], "platform": platform}


# ---------------- Perceptual Hash (creative fatigue) ----------------

def perceptual_hash(img: Image.Image, hash_size: int = 8) -> int:
    """64-bit dHash: resize to (hash_size+1)×hash_size gray, compare adjacent pixels."""
    small = img.convert("L").resize((hash_size + 1, hash_size), Image.LANCZOS)
    px = list(small.getdata())
    bits = 0
    for row in range(hash_size):
        for col in range(hash_size):
            left = px[row * (hash_size + 1) + col]
            right = px[row * (hash_size + 1) + col + 1]
            bits = (bits << 1) | (1 if left > right else 0)
    return bits


def hamming(a: int, b: int) -> int:
    return bin(a ^ b).count("1")


# ---------------- Performance Log (SQLite) ----------------

import sqlite3

DB_PATH = os.path.join(UPLOAD_DIR, "perf.db")  # inside uploads/ so one volume persists all data


def db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("""CREATE TABLE IF NOT EXISTS creatives(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL,
        platform TEXT DEFAULT '',
        headline TEXT DEFAULT '',
        spend REAL DEFAULT 0,
        impressions INTEGER DEFAULT 0,
        clicks INTEGER DEFAULT 0,
        conversions INTEGER DEFAULT 0,
        notes TEXT DEFAULT '',
        phash TEXT DEFAULT '',
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )""")
    return conn


@app.post("/api/perf")
async def log_creative(
    name: str = Form(...),
    platform: str = Form(""),
    headline: str = Form(""),
    spend: float = Form(0),
    impressions: int = Form(0),
    clicks: int = Form(0),
    conversions: int = Form(0),
    notes: str = Form(""),
    image: UploadFile | None = File(None),
):
    phash = ""
    if image is not None:
        try:
            img = await read_image(image)
            phash = str(perceptual_hash(img))
        except HTTPException:
            pass
    conn = db()
    cur = conn.execute(
        "INSERT INTO creatives(name,platform,headline,spend,impressions,clicks,conversions,notes,phash) "
        "VALUES(?,?,?,?,?,?,?,?,?)",
        (name, platform, headline, spend, impressions, clicks, conversions, notes, phash))
    conn.commit()
    row_id = cur.lastrowid
    conn.close()
    return {"id": row_id}


@app.get("/api/perf")
async def list_creatives():
    conn = db()
    rows = conn.execute(
        "SELECT *, "
        "CASE WHEN impressions>0 THEN ROUND(clicks*100.0/impressions,2) ELSE 0 END AS ctr, "
        "CASE WHEN clicks>0 THEN ROUND(spend/clicks,2) ELSE 0 END AS cpc, "
        "CASE WHEN conversions>0 THEN ROUND(spend/conversions,2) ELSE 0 END AS cpa "
        "FROM creatives ORDER BY created_at DESC").fetchall()
    conn.close()
    return {"creatives": [dict(r) for r in rows]}


@app.delete("/api/perf/{row_id}")
async def delete_creative(row_id: int):
    conn = db()
    conn.execute("DELETE FROM creatives WHERE id=?", (row_id,))
    conn.commit()
    conn.close()
    return {"deleted": row_id}


@app.post("/api/perf/check-fatigue")
async def check_fatigue(file: UploadFile = File(...), threshold: int = Form(12)):
    """Compare an image's perceptual hash against logged creatives that have spend.
    Returns nearest matches — low hamming distance = visually similar = fatigue risk."""
    img = await read_image(file)
    h = perceptual_hash(img)
    conn = db()
    rows = conn.execute(
        "SELECT id,name,platform,headline,spend,impressions,clicks,conversions,phash "
        "FROM creatives WHERE phash != '' AND (spend > 0 OR impressions > 0)").fetchall()
    conn.close()
    matches = []
    for r in rows:
        try:
            dist = hamming(h, int(r["phash"]))
        except (ValueError, TypeError):
            continue
        matches.append({**{k: r[k] for k in ("id", "name", "platform", "headline", "spend", "impressions", "clicks", "conversions")},
                        "distance": dist,
                        "similarity": round((64 - dist) / 64 * 100, 1)})
    matches.sort(key=lambda m: m["distance"])
    fatigued = [m for m in matches if m["distance"] <= threshold]
    return {"hash": str(h), "threshold": threshold,
            "matches": matches[:10], "fatigue_risk": bool(fatigued),
            "warning": (f"Too similar to '{fatigued[0]['name']}' "
                        f"({fatigued[0]['similarity']}% match) — expect higher CPM/fatigue."
                        if fatigued else "No close matches among spent creatives.")}


@app.post("/api/validate/specs")
async def validate_specs(
    width: int = Form(...),
    height: int = Form(...),
    fmt: str = Form("PNG"),
    size_kb: float = Form(0),
    platform: str = Form("all"),
):
    fmt = fmt.upper()
    checks = []
    targets = [PLATFORM_SPECS[p] for p in PLATFORM_SPECS] if platform == "all" else \
              [PLATFORM_SPECS[platform]] if platform in PLATFORM_SPECS else []
    if not targets:
        raise HTTPException(400, "Unknown platform")
    for spec in targets:
        issues = []
        w_ok = spec["w"][0] <= width <= spec["w"][1]
        h_ok = spec["h"][0] <= height <= spec["h"][1]
        if not w_ok or not h_ok:
            issues.append(f"size {width}×{height} outside recommended {spec['w'][0]}–{spec['w'][1]}×{spec['h'][0]}–{spec['h'][1]}")
        if fmt not in spec["formats"]:
            issues.append(f"{fmt} not accepted (use {', '.join(spec['formats'])})")
        if size_kb and size_kb / 1024 > spec["max_mb"]:
            issues.append(f"file too large (>{spec['max_mb']} MB)")
        checks.append({"platform": spec["name"], "ok": not issues, "issues": issues})
    return {"width": width, "height": height, "format": fmt, "checks": checks}


# ---------------- Batch Creative Generator ----------------

BATCH_SIZES = {
    **{k: v for k, v in PRESETS.items() if k != "custom"},
    "og-image": (1200, 630),
    "twitter-card": (1200, 675),
}


@app.post("/api/batch")
async def batch_creatives(
    titles: str = Form(...),  # newline or comma separated headlines
    subtitle: str = Form(""),
    presets: str = Form("instagram-post,facebook-post,youtube-thumbnail"),  # comma separated
    gradient: str = Form("ocean"),
    color1: str = Form("#2193b0"),
    color2: str = Form("#6dd5ed"),
    title_color: str = Form("#ffffff"),
    align: str = Form("center"),
    image: UploadFile | None = File(None),
    image_position: str = Form("background"),
    gradients: str = Form(""),  # optional comma list → A/B variants per gradient
    fmt: str = Form("PNG"),
):
    title_list = [t.strip() for t in titles.replace(",", "\n").split("\n") if t.strip()]
    if not title_list:
        raise HTTPException(400, "Provide at least one title")
    if len(title_list) > 20:
        raise HTTPException(400, "Max 20 titles per batch")
    preset_list = [p.strip() for p in presets.split(",") if p.strip() in BATCH_SIZES]
    if not preset_list:
        raise HTTPException(400, "No valid presets selected")
    fmt = fmt.upper()
    if fmt not in ALLOWED_FORMATS:
        fmt = "PNG"

    user_img = await read_image(image) if image is not None else None

    # A/B variant support: rotate through named gradients (each becomes a variant)
    grad_list = [g.strip() for g in gradients.split(",") if g.strip()] or [gradient]
    grad_jobs = []
    for g in grad_list:
        if g in GRADIENTS and g != "custom" and GRADIENTS[g]:
            c1, c2 = GRADIENTS[g][0]
        elif g == "custom" or g not in GRADIENTS:
            c1, c2 = color1, color2
        else:
            c1, c2 = color1, color2
        grad_jobs.append((g, c1, c2))

    buf = io.BytesIO()
    count = 0
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for title in title_list:
            for preset in preset_list:
                w, h = BATCH_SIZES[preset]
                safe = "".join(c if c.isalnum() or c in "-_" else "_" for c in title)[:40]
                for g, gc1, gc2 in grad_jobs:
                    img = render_poster_image(w, h, title, subtitle, g,
                                              gc1, gc2, title_color, align,
                                              user_img, image_position)
                    out = io.BytesIO()
                    if fmt == "JPEG":
                        img.save(out, "JPEG", quality=90)
                        ext = "jpg"
                    elif fmt == "WEBP":
                        img.save(out, "WEBP", quality=90)
                        ext = "webp"
                    else:
                        img.save(out, "PNG")
                        ext = "png"
                    suffix = f"__{g}" if len(grad_jobs) > 1 else ""
                    zf.writestr(f"{preset}__{safe}{suffix}.{ext}", out.getvalue())
                    count += 1
    buf.seek(0)
    return StreamingResponse(buf, media_type="application/zip", headers={
        "Content-Disposition": f'attachment; filename="creatives-batch-{uuid.uuid4().hex[:8]}.zip"'
    })


# ---------------- Video Tools (ffmpeg via imageio-ffmpeg) ----------------

import re
import subprocess
import tempfile

import imageio_ffmpeg

FFMPEG = imageio_ffmpeg.get_ffmpeg_exe()

VIDEO_SPECS = {
    "meta-reels":   {"name": "Meta Reels/Stories", "ar": (0.4, 0.6), "dur": (3, 90), "max_mb": 300},
    "meta-feed":    {"name": "Meta Feed Video", "ar": (0.5, 2.0), "dur": (1, 240), "max_mb": 300},
    "tiktok":       {"name": "TikTok", "ar": (0.4, 0.6), "dur": (3, 600), "max_mb": 500},
    "youtube":      {"name": "YouTube Ad", "ar": (0.5, 2.4), "dur": (6, 180), "max_mb": 256},
    "google-demand": {"name": "Google Demand Gen", "ar": (0.5, 2.0), "dur": (5, 120), "max_mb": 150},
}


def _run_ffmpeg(args: list, timeout: int = 300) -> subprocess.CompletedProcess:
    return subprocess.run([FFMPEG, "-y", "-hide_banner", "-loglevel", "error"] + args,
                          capture_output=True, timeout=timeout)


def _probe_video(path: str) -> dict:
    """Parse ffmpeg -i stderr for stream metadata."""
    proc = subprocess.run([FFMPEG, "-hide_banner", "-i", path],
                          capture_output=True, text=True, timeout=30)
    info = proc.stderr
    m = re.search(r"Duration: (\d+):(\d+):([\d.]+)", info)
    duration = int(m.group(1)) * 3600 + int(m.group(2)) * 60 + float(m.group(3)) if m else 0
    vstream = re.search(r"Stream .*Video: (\S+).*?(\d{2,5})x(\d{2,5}).*?(\d+(?:\.\d+)?) fps", info)
    codec, w, h, fps = (vstream.group(1), int(vstream.group(2)), int(vstream.group(3)),
                        float(vstream.group(4))) if vstream else ("unknown", 0, 0, 0)
    ast = re.search(r"Stream .*Audio:", info)
    return {"duration": round(duration, 2), "width": w, "height": h,
            "fps": fps, "codec": codec, "has_audio": bool(ast)}


async def _save_upload(file: UploadFile, suffix: str) -> str:
    data = await file.read()
    if len(data) > 500_000_000:
        raise HTTPException(400, "Video too large (500MB max)")
    fd, path = tempfile.mkstemp(suffix=suffix, dir=UPLOAD_DIR)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    return path


OUTPUT_DIR = os.path.join(UPLOAD_DIR, "_outputs")
os.makedirs(OUTPUT_DIR, exist_ok=True)


def _persist_temp(src_path: str, suffix: str = ".mp4") -> str:
    """Copy output to a stable path inside OUTPUT_DIR (cleaned hourly)."""
    import shutil
    import time
    dst = os.path.join(OUTPUT_DIR, f"{uuid.uuid4().hex}{suffix}")
    shutil.copyfile(src_path, dst)
    # opportunistic cleanup of outputs older than 1 hour
    cutoff = time.time() - 3600
    try:
        for f in os.listdir(OUTPUT_DIR):
            fp = os.path.join(OUTPUT_DIR, f)
            if os.path.isfile(fp) and os.path.getmtime(fp) < cutoff:
                os.unlink(fp)
    except OSError:
        pass
    return dst


def _video_file_response(path: str, out_name: str) -> FileResponse:
    return FileResponse(path, media_type="video/mp4",
                        filename=f"{out_name}-{uuid.uuid4().hex[:8]}.mp4")


@app.post("/api/video/info")
async def video_info(file: UploadFile = File(...)):
    path = await _save_upload(file, ".mp4")
    try:
        meta = await asyncio.to_thread(_probe_video, path)
    finally:
        os.unlink(path)
    meta["aspect"] = round(meta["width"] / meta["height"], 3) if meta["height"] else 0
    return meta


@app.post("/api/video/thumbnail")
async def video_thumbnail(
    file: UploadFile = File(...),
    time_sec: float = Form(1.0),
):
    src = await _save_upload(file, ".mp4")
    out = src + ".jpg"
    try:
        proc = await asyncio.to_thread(_run_ffmpeg, ["-ss", str(time_sec), "-i", src,
                            "-frames:v", "1", "-q:v", "3", out])
        if proc.returncode != 0 or not os.path.exists(out):
            raise HTTPException(500, "Could not extract frame: " + proc.stderr.decode()[-300:])
        persisted = _persist_temp(out, ".jpg")
        return FileResponse(persisted, media_type="image/jpeg",
                            filename=f"thumb-{uuid.uuid4().hex[:8]}.jpg")
    finally:
        for p in (src, out):
            if os.path.exists(p):
                os.unlink(p)


@app.post("/api/video/resize")
async def video_resize(
    file: UploadFile = File(...),
    width: int = Form(...),
    height: int = Form(...),
    mode: str = Form("fit"),  # fit | cover | stretch
):
    src = await _save_upload(file, ".mp4")
    out = src + ".out.mp4"
    w, h = max(2, width), max(2, height)
    if mode == "cover":
        vf = f"scale={w}:{h}:force_original_aspect_ratio=increase,crop={w}:{h}"
    elif mode == "stretch":
        vf = f"scale={w}:{h}"
    else:  # fit — scale to fit inside, pad with black
        vf = (f"scale={w}:{h}:force_original_aspect_ratio=decrease,"
              f"pad={w}:{h}:(ow-iw)/2:(oh-ih)/2:color=black")
    try:
        proc = await asyncio.to_thread(_run_ffmpeg, ["-i", src, "-vf", vf, "-c:v", "libx264", "-preset", "fast",
                            "-crf", "23", "-pix_fmt", "yuv420p", "-c:a", "aac",
                            "-movflags", "+faststart", out], timeout=600)
        if proc.returncode != 0 or not os.path.exists(out):
            raise HTTPException(500, "Resize failed: " + proc.stderr.decode()[-300:])
        return _video_file_response(_persist_temp(out), "resized")
    finally:
        for p in (src, out):
            if os.path.exists(p):
                os.unlink(p)


@app.post("/api/video/compress")
async def video_compress(
    file: UploadFile = File(...),
    crf: int = Form(28),  # 0-51, higher = smaller
    max_width: int = Form(0),  # 0 = keep
):
    src = await _save_upload(file, ".mp4")
    out = src + ".out.mp4"
    crf = max(18, min(crf, 40))
    vf = f"scale='min({max_width},iw)':-2" if max_width else "null"
    try:
        args = ["-i", src]
        if vf != "null":
            args += ["-vf", vf]
        args += ["-c:v", "libx264", "-preset", "medium", "-crf", str(crf),
                 "-pix_fmt", "yuv420p", "-c:a", "aac", "-b:a", "128k",
                 "-movflags", "+faststart", out]
        proc = await asyncio.to_thread(_run_ffmpeg, args, timeout=600)
        if proc.returncode != 0 or not os.path.exists(out):
            raise HTTPException(500, "Compress failed: " + proc.stderr.decode()[-300:])
        return _video_file_response(_persist_temp(out), "compressed")
    finally:
        for p in (src, out):
            if os.path.exists(p):
                os.unlink(p)


@app.post("/api/video/slideshow")
async def video_slideshow(
    images: list[UploadFile] = File(...),
    seconds_per_slide: float = Form(3.0),
    width: int = Form(1080),
    height: int = Form(1080),
    transition: str = Form("none"),  # none | fade
):
    """Turn a set of images into an MP4 slideshow."""
    if not images:
        raise HTTPException(400, "Upload at least one image")
    if len(images) > 30:
        raise HTTPException(400, "Max 30 images per slideshow")
    tmpdir = tempfile.mkdtemp(dir=UPLOAD_DIR)
    try:
        paths = []
        for i, f in enumerate(images):
            img = await read_image(f)
            img = img.convert("RGB")
            img = ImageOps.fit(img, (width, height), Image.LANCZOS)
            p = os.path.join(tmpdir, f"s{i:02d}.jpg")
            img.save(p, "JPEG", quality=90)
            paths.append(p)
        # concat demuxer with per-image duration
        listfile = os.path.join(tmpdir, "list.txt")
        with open(listfile, "w") as lf:
            dur = f"{seconds_per_slide:.2f}"
            for p in paths:
                lf.write(f"file '{p.replace(os.sep, '/')}'\n")
                lf.write(f"duration {dur}\n")
            lf.write(f"file '{paths[-1].replace(os.sep, '/')}'\n")  # last frame repeat
        out = os.path.join(tmpdir, "slideshow.mp4")
        vf = "fade=t=in:st=0:d=0.5,fade=t=out:st=0:d=0.5" if transition == "fade" else "null"
        vf_chain = ("format=yuv420p" if vf == "null"
                    else f"{vf},format=yuv420p")
        proc = await asyncio.to_thread(_run_ffmpeg, ["-f", "concat", "-safe", "0", "-i", listfile,
                            "-vf", vf_chain, "-c:v", "libx264", "-preset", "fast",
                            "-pix_fmt", "yuv420p", "-r", "30",
                            "-movflags", "+faststart", out], timeout=600)
        if proc.returncode != 0 or not os.path.exists(out):
            raise HTTPException(500, "Slideshow failed: " + proc.stderr.decode()[-300:])
        return _video_file_response(_persist_temp(out), "slideshow")
    finally:
        import shutil
        shutil.rmtree(tmpdir, ignore_errors=True)


@app.post("/api/video/validate")
async def video_validate(
    file: UploadFile = File(...),
    platform: str = Form("all"),
):
    """Probe a video and check specs against platform requirements."""
    path = await _save_upload(file, ".mp4")
    file_size_mb = os.path.getsize(path) / 1e6
    try:
        meta = await asyncio.to_thread(_probe_video, path)
    finally:
        os.unlink(path)
    checks = []
    targets = list(VIDEO_SPECS.values()) if platform == "all" else \
              [VIDEO_SPECS[platform]] if platform in VIDEO_SPECS else []
    if not targets:
        raise HTTPException(400, "Unknown platform")
    ar = meta["width"] / meta["height"] if meta["height"] else 0
    for spec in targets:
        issues = []
        if meta["duration"] and not (spec["dur"][0] <= meta["duration"] <= spec["dur"][1]):
            issues.append(f"duration {meta['duration']}s outside {spec['dur'][0]}–{spec['dur'][1]}s")
        if ar and not (spec["ar"][0] <= ar <= spec["ar"][1]):
            issues.append(f"aspect {ar:.2f} outside {spec['ar'][0]}–{spec['ar'][1]}")
        if file_size_mb > spec["max_mb"]:
            issues.append(f"file {file_size_mb:.1f}MB exceeds {spec['max_mb']}MB")
        checks.append({"platform": spec["name"], "ok": not issues, "issues": issues})
    return {"metadata": meta, "size_mb": round(file_size_mb, 2), "checks": checks}


# ---------------- Ad Account Warm-up Tracker ----------------

def _ensure_accounts_table(conn):
    conn.execute("""CREATE TABLE IF NOT EXISTS accounts(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL,
        platform TEXT DEFAULT '',
        created_date TEXT NOT NULL,
        daily_cap REAL DEFAULT 20,
        pixel_installed INTEGER DEFAULT 0,
        business_verified INTEGER DEFAULT 0,
        payment_added INTEGER DEFAULT 0,
        warmup_started TEXT DEFAULT '',
        notes TEXT DEFAULT '',
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )""")
    conn.execute("""CREATE TABLE IF NOT EXISTS warmup_steps(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        account_id INTEGER NOT NULL,
        step TEXT NOT NULL,
        done INTEGER DEFAULT 0,
        done_date TEXT DEFAULT ''
    )""")


WARMUP_STEPS = [
    "Business Manager created & verified",
    "Ad account payment method added",
    "Pixel/CAPI installed and firing",
    "Page/profile warmed (posts, followers)",
    "PPE or LPV campaign live (learning phase)",
    "3–5 days of consistent spend, no edits",
    "Switch objective to Conversions",
    "Scale budget ≤20% every 48–72h",
]


def warmup_phase(account_age_days: int, pixel_ok: bool) -> dict:
    """Suggest warm-up phase based on account age and pixel status."""
    if account_age_days < 3:
        return {"phase": "Setup", "advice": "Verify BM, add payment, install pixel. No spend yet."}
    if account_age_days < 7 or not pixel_ok:
        return {"phase": "Warm-up (PPE/LPV)", "advice": "Run low-budget engagement or landing-page-view campaigns. Keep edits minimal. $10–20/day."}
    if account_age_days < 14:
        return {"phase": "Learning → Conversions", "advice": "Pixel should have data now. Switch to conversion objective, keep budget stable 3–5 days."}
    return {"phase": "Scale", "advice": "Account is aged. Increase budget gradually (≤20% per 48–72h), rotate creatives on fatigue."}


@app.post("/api/accounts")
async def create_account(
    name: str = Form(...),
    platform: str = Form("meta"),
    created_date: str = Form(...),  # YYYY-MM-DD
    daily_cap: float = Form(20),
    pixel_installed: bool = Form(False),
    business_verified: bool = Form(False),
    payment_added: bool = Form(False),
    notes: str = Form(""),
):
    conn = db()
    _ensure_accounts_table(conn)
    cur = conn.execute(
        "INSERT INTO accounts(name,platform,created_date,daily_cap,pixel_installed,business_verified,payment_added,notes) "
        "VALUES(?,?,?,?,?,?,?,?)",
        (name, platform, created_date, daily_cap,
         int(pixel_installed), int(business_verified), int(payment_added), notes))
    acc_id = cur.lastrowid
    for step in WARMUP_STEPS:
        conn.execute("INSERT INTO warmup_steps(account_id,step) VALUES(?,?)", (acc_id, step))
    conn.commit()
    conn.close()
    return {"id": acc_id}


@app.get("/api/accounts")
async def list_accounts():
    import datetime
    conn = db()
    _ensure_accounts_table(conn)
    accounts = conn.execute("SELECT * FROM accounts ORDER BY created_date DESC").fetchall()
    out = []
    today = datetime.date.today()
    for a in accounts:
        try:
            age = (today - datetime.date.fromisoformat(a["created_date"])).days
        except ValueError:
            age = 0
        steps = conn.execute(
            "SELECT * FROM warmup_steps WHERE account_id=?", (a["id"],)).fetchall()
        done = sum(1 for s in steps if s["done"])
        phase = warmup_phase(age, bool(a["pixel_installed"]))
        out.append({**dict(a), "age_days": age, "steps_done": done,
                    "steps_total": len(steps), "phase": phase,
                    "steps": [dict(s) for s in steps]})
    conn.close()
    return {"accounts": out}


@app.post("/api/accounts/{acc_id}/step/{step_id}")
async def toggle_step(acc_id: int, step_id: int, done: bool = Form(...)):
    import datetime
    conn = db()
    _ensure_accounts_table(conn)
    conn.execute("UPDATE warmup_steps SET done=?, done_date=? WHERE id=? AND account_id=?",
                 (int(done), datetime.date.today().isoformat() if done else "", step_id, acc_id))
    conn.commit()
    conn.close()
    return {"ok": True}


@app.delete("/api/accounts/{acc_id}")
async def delete_account(acc_id: int):
    conn = db()
    _ensure_accounts_table(conn)
    conn.execute("DELETE FROM warmup_steps WHERE account_id=?", (acc_id,))
    conn.execute("DELETE FROM accounts WHERE id=?", (acc_id,))
    conn.commit()
    conn.close()
    return {"deleted": acc_id}


# ---------------- Lander Generator ----------------

import base64
import html as html_mod


def _esc(s: str) -> str:
    return html_mod.escape(s or "", quote=True)


def render_lander(template: str, headline: str, subhead: str, bullets: list,
                  cta_text: str, cta_url: str, color1: str, color2: str,
                  bg: str, image_b64: str, footer: str,
                  biz_name: str = "", website_url: str = "",
                  privacy_url: str = "", terms_url: str = "",
                  about_text: str = "",
                  exit_popup: bool = False,
                  popup_headline: str = "", popup_offer: str = "",
                  popup_cta: str = "Claim Offer", popup_cta_url: str = "") -> str:
    """Render a self-contained, dependency-free HTML lander."""
    c1, c2 = _esc(color1), _esc(color2)
    bg_style = (f"background:linear-gradient(135deg,{c1},{c2});"
                if bg == "gradient" else "background:#0f1117;")
    bullets_html = "".join(f"<li>{_esc(b)}</li>" for b in bullets if b.strip())
    img_html = (f'<img src="data:image/jpeg;base64,{image_b64}" alt="" '
                f'style="max-width:100%;border-radius:16px;margin-bottom:24px">'
                if image_b64 else "")
    bullets_section = (f'<ul class="bullets">{bullets_html}</ul>' if bullets_html else "")

    about_html = (f'<div class="about"><h3>About { _esc(biz_name) or "us" }</h3>'
                  f'<p>{_esc(about_text)}</p></div>' if about_text else "")
    trust_links = ""
    if website_url or privacy_url or terms_url:
        parts = []
        if website_url:
            parts.append(f'<a href="{_esc(website_url)}" rel="noopener">Website</a>')
        if privacy_url:
            parts.append(f'<a href="{_esc(privacy_url)}" rel="noopener">Privacy Policy</a>')
        if terms_url:
            parts.append(f'<a href="{_esc(terms_url)}" rel="noopener">Terms</a>')
        trust_links = '<div class="trust">' + " · ".join(parts) + "</div>"
    biz_line = f"© {__import__('datetime').date.today().year} {_esc(biz_name)}" if biz_name else ""
    footer_html = " · ".join(x for x in [biz_line, _esc(footer)] if x)

    # Optional exit-intent popup (legit CRO — shows once when visitor moves to close)
    popup_html = ""
    if exit_popup and (popup_headline or popup_offer):
        popup_html = f"""
<div id="exitpop" style="display:none;position:fixed;inset:0;background:rgba(0,0,0,.6);z-index:999;align-items:center;justify-content:center">
  <div style="background:#fff;color:#111;border-radius:16px;max-width:420px;width:90%;padding:32px;text-align:center;position:relative">
    <button onclick="document.getElementById('exitpop').style.display='none'" style="position:absolute;top:12px;right:14px;background:none;border:none;font-size:20px;cursor:pointer;color:#888">×</button>
    <h2 style="font-size:24px;margin-bottom:10px">{_esc(popup_headline)}</h2>
    <p style="color:#444;margin-bottom:20px">{_esc(popup_offer)}</p>
    <a href="{_esc(popup_cta_url or '#')}" style="display:inline-block;background:#4f6ef7;color:#fff;padding:14px 32px;border-radius:10px;font-weight:700;text-decoration:none">{_esc(popup_cta)}</a>
  </div>
</div>
<script>
(function(){{
  var shown=false;
  document.addEventListener('mouseout',function(e){{
    if(!shown && !e.relatedTarget && e.clientY<=0){{
      shown=true;
      document.getElementById('exitpop').style.display='flex';
    }}
  }});
  document.addEventListener('visibilitychange',function(){{
    if(!shown && document.hidden){{shown=true;document.getElementById('exitpop').style.display='flex';}}
  }});
}})();
</script>"""

    body_inner = {
        "minimal": f"""
          <h1>{_esc(headline)}</h1>
          <p class="sub">{_esc(subhead)}</p>
          {img_html}
          {bullets_section}
          <a class="cta" href="{_esc(cta_url)}" rel="noopener">{_esc(cta_text)}</a>""",
        "hero": f"""
          <div class="badge">New</div>
          <h1>{_esc(headline)}</h1>
          <p class="sub">{_esc(subhead)}</p>
          <a class="cta big" href="{_esc(cta_url)}" rel="noopener">{_esc(cta_text)}</a>
          <p class="fine">No credit card required · Cancel anytime</p>""",
        "features": f"""
          <h1>{_esc(headline)}</h1>
          <p class="sub">{_esc(subhead)}</p>
          <div class="cards">{''.join(f'<div class="card"><h3>{_esc(b.split("—")[0].split("-")[0].strip()[:30])}</h3><p>{_esc(b)}</p></div>' for b in bullets if b.strip())}</div>
          <a class="cta" href="{_esc(cta_url)}" rel="noopener">{_esc(cta_text)}</a>""",
        "waitlist": f"""
          <h1>{_esc(headline)}</h1>
          <p class="sub">{_esc(subhead)}</p>
          {img_html}
          <form class="cta-form" onsubmit="event.preventDefault();this.querySelector('button').textContent='You\\'re on the list!';">
            <input type="email" placeholder="Enter your email" required>
            <button type="submit">{_esc(cta_text)}</button>
          </form>
          <p class="fine">We respect your inbox. Unsubscribe anytime.</p>""",
        "product": f"""
          {img_html}
          <h1>{_esc(headline)}</h1>
          <p class="sub">{_esc(subhead)}</p>
          {bullets_section}
          <a class="cta big" href="{_esc(cta_url)}" rel="noopener">{_esc(cta_text)}</a>""",
        "article": f"""
          <article style="text-align:left;max-width:640px;margin:0 auto">
            <h1 style="font-size:clamp(26px,4vw,36px)">{_esc(headline)}</h1>
            <p class="sub" style="text-align:left">{_esc(subhead)}</p>
            {''.join(f'<p style="margin:18px 0;font-size:16px;line-height:1.7;color:rgba(255,255,255,.9)">{_esc(b)}</p>' for b in bullets if b.strip())}
            <div style="text-align:center;margin:28px 0">
              <a class="cta" href="{_esc(cta_url)}" rel="noopener">{_esc(cta_text)}</a>
            </div>
          </article>""",
        "leadmagnet": f"""
          <div style="max-width:560px;margin:0 auto">
            <h1>{_esc(headline)}</h1>
            <p class="sub">{_esc(subhead)}</p>
            {bullets_section}
            <form class="cta-form" onsubmit="event.preventDefault();this.querySelector('button').textContent='Sent! Check your inbox.';">
              <input type="email" placeholder="Your best email" required>
              <button type="submit">{_esc(cta_text)}</button>
            </form>
            <p class="fine">Instant access · No spam · Unsubscribe anytime</p>
          </div>""",
    }.get(template, "")

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>{_esc(headline)}</title>
<meta name="description" content="{_esc(subhead)}">
<style>
  *{{box-sizing:border-box;margin:0;padding:0}}
  body{{font-family:-apple-system,'Segoe UI',Roboto,sans-serif;color:#fff;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:40px 20px;{bg_style}}}
  .wrap{{max-width:640px;width:100%;text-align:center}}
  .badge{{display:inline-block;background:rgba(255,255,255,.15);padding:6px 16px;border-radius:20px;font-size:13px;margin-bottom:20px}}
  h1{{font-size:clamp(28px,5vw,44px);font-weight:800;line-height:1.15;margin-bottom:16px}}
  .sub{{font-size:18px;color:rgba(255,255,255,.85);margin-bottom:28px;line-height:1.5}}
  .bullets{{list-style:none;text-align:left;max-width:420px;margin:0 auto 30px}}
  .bullets li{{padding:10px 0 10px 30px;position:relative;font-size:16px;border-bottom:1px solid rgba(255,255,255,.1)}}
  .bullets li::before{{content:'✓';position:absolute;left:0;color:#4ade80;font-weight:700}}
  .cards{{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:14px;margin-bottom:30px;text-align:left}}
  .card{{background:rgba(255,255,255,.08);border-radius:12px;padding:18px}}
  .card h3{{font-size:15px;margin-bottom:8px}}
  .card p{{font-size:13px;color:rgba(255,255,255,.75)}}
  .cta{{display:inline-block;background:#fff;color:#111;padding:16px 40px;border-radius:10px;font-weight:700;font-size:17px;text-decoration:none;margin-top:8px}}
  .cta.big{{padding:18px 48px;font-size:19px}}
  .cta-form{{display:flex;gap:10px;max-width:420px;margin:0 auto}}
  .cta-form input{{flex:1;padding:15px;border:none;border-radius:10px;font-size:16px}}
  .cta-form button{{padding:15px 24px;border:none;border-radius:10px;background:#4f6ef7;color:#fff;font-weight:700;font-size:16px;cursor:pointer}}
  .fine{{font-size:12px;color:rgba(255,255,255,.6);margin-top:18px}}
  .about{{max-width:560px;margin:36px auto 0;padding-top:24px;border-top:1px solid rgba(255,255,255,.15);text-align:left}}
  .about h3{{font-size:15px;margin-bottom:8px}}
  .about p{{font-size:13px;color:rgba(255,255,255,.7);line-height:1.5}}
  .trust{{margin-top:14px;font-size:12px}}
  .trust a{{color:rgba(255,255,255,.7);margin:0 6px;text-decoration:underline}}
  footer{{margin-top:50px;font-size:12px;color:rgba(255,255,255,.5)}}
</style>
</head>
<body>
<div class="wrap">
{body_inner}
{about_html}
{trust_links}
  <footer>{footer_html}</footer>
{popup_html}
</div>
</body>
</html>"""


@app.post("/api/lander")
async def make_lander(
    template: str = Form("hero"),
    headline: str = Form(...),
    subhead: str = Form(""),
    bullets: str = Form(""),  # newline separated
    cta_text: str = Form("Get Started"),
    cta_url: str = Form("#"),
    color1: str = Form("#4f6ef7"),
    color2: str = Form("#8b5cf6"),
    bg: str = Form("gradient"),
    image: UploadFile | None = File(None),
    footer: str = Form(""),
    biz_name: str = Form(""),
    website_url: str = Form(""),
    privacy_url: str = Form(""),
    terms_url: str = Form(""),
    about_text: str = Form(""),
    exit_popup: bool = Form(False),
    popup_headline: str = Form(""),
    popup_offer: str = Form(""),
    popup_cta: str = Form("Claim Offer"),
    popup_cta_url: str = Form(""),
):
    bullet_list = [b.strip() for b in bullets.replace(",", "\n").split("\n") if b.strip()][:12]
    image_b64 = ""
    if image is not None:
        data = await image.read()
        if len(data) > 3_000_000:
            raise HTTPException(400, "Image too large — keep under ~3MB (it gets embedded)")
        image_b64 = base64.b64encode(data).decode()
    page = render_lander(template, headline, subhead, bullet_list, cta_text,
                         cta_url, color1, color2, bg, image_b64, footer,
                         biz_name, website_url, privacy_url, terms_url, about_text,
                         exit_popup, popup_headline, popup_offer, popup_cta,
                         popup_cta_url)
    return StreamingResponse(
        io.BytesIO(page.encode()),
        media_type="text/html",
        headers={"Content-Disposition":
                 f'attachment; filename="lander-{uuid.uuid4().hex[:8]}.html"'})


# ---------------- Page Sanitizer (your own pages) ----------------

from html.parser import HTMLParser

TRACKER_DOMAINS = [
    "facebook.net", "facebook.com/tr", "doubleclick.net", "google-analytics.com",
    "googletagmanager.com", "analytics.google.com", "hotjar.com", "clarity.ms",
    "tiktok.com/i18n", "ads-twitter.com", "bat.bing.com", "scorecardresearch.com",
    "taboola.com", "outbrain.com", "mgid.com", "revcontent.com",
]

SKIP_CONTENT_TAGS = {"script", "iframe", "object", "embed", "noscript", "template", "applet"}
VOID_TAGS = {"img", "br", "hr", "input", "meta", "link", "area", "base", "col", "embed", "source", "track", "wbr"}


class PageSanitizer(HTMLParser):
    """Strip scripts, trackers, iframes and inline handlers from HTML you own.
    Keeps content, inline <style>, and local resources."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.out = []
        self.skip_depth = 0

    def _is_tracker(self, attrs) -> bool:
        for name, val in attrs:
            if val and name in ("src", "href", "action", "data-src"):
                v = val.lower()
                if any(d in v for d in TRACKER_DOMAINS):
                    return True
        return False

    def _clean_attrs(self, tag, attrs):
        cleaned = []
        for name, val in attrs:
            lname = name.lower()
            if lname.startswith("on"):  # inline event handlers
                continue
            if lname in ("src", "href", "action", "data-src", "poster") and val \
               and val.strip().lower().startswith("javascript:"):
                continue
            cleaned.append((name, val))
        return cleaned

    def handle_starttag(self, tag, attrs):
        t = tag.lower()
        if self.skip_depth:
            if t in SKIP_CONTENT_TAGS:
                self.skip_depth += 1
            return
        if t in SKIP_CONTENT_TAGS:
            self.skip_depth = 1
            return
        if t == "meta":
            # keep charset/viewport, drop refresh redirects
            ad = dict(attrs)
            if ad.get("http-equiv", "").lower() == "refresh":
                return
        if t == "link":
            rel = dict(attrs).get("rel", "").lower()
            if "icon" not in rel:
                return  # drop stylesheets/scripts/preloads
        if self._is_tracker(attrs):
            return
        cleaned = self._clean_attrs(t, attrs)
        attr_str = "".join(f' {n}="{html_mod.escape(v or "", quote=True)}"' for n, v in cleaned)
        if t in VOID_TAGS:
            self.out.append(f"<{t}{attr_str}>")
        else:
            self.out.append(f"<{t}{attr_str}>")

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)
        t = tag.lower()
        if t not in VOID_TAGS and t not in SKIP_CONTENT_TAGS:
            self.handle_endtag(tag)

    def handle_endtag(self, tag):
        t = tag.lower()
        if self.skip_depth:
            if t in SKIP_CONTENT_TAGS:
                self.skip_depth -= 1
            return
        if t in VOID_TAGS or t in SKIP_CONTENT_TAGS:
            return
        self.out.append(f"</{t}>")

    def handle_data(self, data):
        if not self.skip_depth:
            self.out.append(html_mod.escape(data, quote=False))

    def handle_entityref(self, name):
        if not self.skip_depth:
            self.out.append(f"&{name};")

    def handle_charref(self, name):
        if not self.skip_depth:
            self.out.append(f"&#{name};")

    def handle_comment(self, data):
        pass  # strip comments (often hide tracking/obfuscation)


@app.post("/api/sanitize")
async def sanitize_page(file: UploadFile = File(...)):
    """Sanitize an HTML page you own: removes scripts, iframes, trackers,
    inline handlers and comments. Keeps text content, inline styles, images."""
    data = await file.read()
    if len(data) > 10_000_000:
        raise HTTPException(400, "File too large (10MB max)")
    text = data.decode("utf-8", errors="replace")
    parser = PageSanitizer()
    try:
        parser.feed(text)
        parser.close()
    except Exception as e:
        raise HTTPException(400, f"Could not parse HTML: {e}")
    clean = "".join(parser.out)
    # stats for the UI
    removed = text.count("<script") + text.count("<iframe") + len(TRACKER_DOMAINS)
    return StreamingResponse(
        io.BytesIO(clean.encode()),
        media_type="text/html",
        headers={
            "Content-Disposition": f'attachment; filename="clean-{uuid.uuid4().hex[:8]}.html"',
            "X-Original-Size": str(len(data)),
            "X-Clean-Size": str(len(clean.encode())),
        })


# ---------------- Technical Page Analysis ----------------

import ssl
import time
import urllib.request
import urllib.error


class _RedirectTracker(urllib.request.HTTPRedirectHandler):
    def __init__(self):
        self.chain = []

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        self.chain.append((code, req.full_url, newurl))
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _fetch_page(url: str, timeout: int = 15) -> dict:
    """Fetch a page, tracking redirects and timing. Returns metadata dict."""
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    tracker = _RedirectTracker()
    opener = urllib.request.build_opener(tracker)
    req = urllib.request.Request(url, headers={
        "User-Agent": "Mozilla/5.0 (compatible; DocStudioTechCheck/1.0)"})
    start = time.time()
    try:
        resp = opener.open(req, timeout=timeout)
        body = resp.read(2_000_000)  # cap at 2MB
        load_ms = int((time.time() - start) * 1000)
        return {
            "ok": True, "final_url": resp.geturl(), "status": resp.status,
            "load_ms": load_ms, "redirects": tracker.chain,
            "html": body.decode("utf-8", errors="replace"),
            "content_type": resp.headers.get("Content-Type", ""),
        }
    except urllib.error.HTTPError as e:
        return {"ok": False, "error": f"HTTP {e.code}", "final_url": url,
                "redirects": tracker.chain, "load_ms": int((time.time() - start) * 1000)}
    except Exception as e:
        return {"ok": False, "error": str(e), "final_url": url,
                "redirects": tracker.chain, "load_ms": int((time.time() - start) * 1000)}


def _visible_text(html: str, max_chars: int = 8000) -> str:
    """Extract visible text: strip scripts, styles, tags, comments."""
    h = re.sub(r"(?is)<(script|style|noscript|iframe|svg)[^>]*>.*?</\1>", " ", html)
    h = re.sub(r"(?s)<!--.*?-->", " ", h)
    h = re.sub(r"<[^>]+>", " ", h)
    h = re.sub(r"\s+", " ", h)
    return h.strip()[:max_chars]


def _policy_scan(text: str, platform: str) -> dict:
    """Run POLICY_RULES against text — shared logic with /api/validate/copy."""
    platform = platform.lower()
    active = POLICY_RULES if platform == "all" else \
             [r for r in POLICY_RULES if platform in r["platforms"]]
    flags = []
    tl = text.lower()
    for rule in active:
        hits = [t for t in rule["terms"] if _word_boundary_match(tl, t)]
        if hits:
            flags.append({"category": rule["category"], "severity": rule["severity"],
                          "matched": hits[:8], "note": rule["note"]})
    score = max(0, 100 - sum(30 if f["severity"] == "prohibited" else
                            15 if f["severity"] == "restricted" else 5
                            for f in flags))
    verdict = "PASS" if score >= 85 else "REVIEW" if score >= 60 else "HIGH RISK"
    return {"score": score, "verdict": verdict, "flags": flags}


def analyze_tech_page(url: str, platform: str = "all") -> dict:
    page = _fetch_page(url)
    issues = []
    checks = []

    def check(name, ok, detail="", severity="high"):
        checks.append({"name": name, "ok": bool(ok), "detail": detail, "severity": severity})
        if not ok:
            issues.append({"check": name, "detail": detail, "severity": severity})

    if not page["ok"]:
        return {"url": url, "reachable": False, "error": page["error"],
                "load_ms": page["load_ms"], "checks": checks, "issues": issues,
                "score": 0}

    final = page["final_url"]
    html = page["html"]
    lower = html.lower()

    # 1. HTTPS
    check("HTTPS", final.startswith("https://"),
          "Page served over HTTPS" if final.startswith("https://") else "Not HTTPS — browsers and reviewers flag this", "high")

    # 2. Redirect chain
    n_redir = len(page["redirects"])
    check("Redirect chain", n_redir <= 2,
          f"{n_redir} redirect(s)" if n_redir else "Direct load, no redirects",
          "medium" if n_redir > 2 else "low")
    if n_redir > 2:
        issues[-1]["detail"] = f"{n_redir} redirects — slow and looks suspicious to reviewers"

    # 3. Load time
    ms = page["load_ms"]
    check("Load time", ms < 3000, f"{ms}ms", "medium")
    if ms >= 3000:
        issues[-1]["detail"] = f"{ms}ms is slow — ad platforms penalize slow landers"

    # 4. Title
    m = re.search(r"<title[^>]*>([^<]+)</title>", html, re.I)
    check("Title tag", bool(m and m.group(1).strip()),
          m.group(1).strip()[:60] if m else "Missing <title>", "medium")

    # 5. Meta description
    check("Meta description", bool(re.search(r'<meta[^>]+name=["\']description["\'][^>]+content=["\'][^"\']{10,}', html, re.I)),
          "Present" if re.search(r'<meta[^>]+name=["\']description["\']', html, re.I) else "Missing", "low")

    # 6. Viewport (mobile)
    vp_ok = bool(re.search(r'<meta[^>]+name=["\']?viewport', lower))
    check("Mobile viewport", vp_ok,
          "Present" if vp_ok else "Missing — mobile ads will render poorly", "high")

    # 7. OG tags (link preview quality)
    og_count = len(re.findall(r'property=["\']og:', html, re.I))
    check("Open Graph tags", og_count >= 2, f"{og_count} og: tags found", "low")

    # 8. Privacy/terms/contact signals (trust for reviewers)
    trust_hits = sum(1 for kw in ("privacy", "terms", "contact", "about") if kw in lower)
    check("Trust signals", trust_hits >= 2,
          f"{trust_hits}/4 trust keywords (privacy/terms/contact/about)", "medium")

    # 9. Content size (thin content check)
    text_len = len(re.sub(r"<[^>]+>|\s+", "", html))
    check("Content depth", text_len > 300, f"~{text_len} chars of text", "medium")
    if text_len <= 300:
        issues[-1]["detail"] = "Thin content — reviewers treat near-empty pages as suspicious"

    # 10. Heavy scripts/trackers
    n_scripts = len(re.findall(r"<script", html, re.I))
    check("Script weight", n_scripts <= 10, f"{n_scripts} <script> tags", "low")

    # 11. Forms present (lead capture works)
    has_form = "<form" in lower
    check("Lead form", has_form or True,  # informational, not pass/fail
          "Form found" if has_form else "No form — may be informational page", "low")

    # 12. Canonical / duplicate
    check("Charset", 'charset' in lower[:2000], "Declared" if 'charset' in lower[:2000] else "Missing charset", "low")

    # 10b. Cross-check page content against ad policies
    visible = _visible_text(html)
    title_m = re.search(r"<title[^>]*>([^<]+)</title>", html, re.I)
    meta_m = re.search(r'<meta[^>]+name=["\']description["\'][^>]+content=["\']([^"\']+)', html, re.I)
    scan_text = " ".join(x for x in [
        title_m.group(1) if title_m else "",
        meta_m.group(1) if meta_m else "",
        visible[:4000],
    ] if x)
    policy = _policy_scan(scan_text, platform)

    high = sum(1 for i in issues if i["severity"] == "high")
    med = sum(1 for i in issues if i["severity"] == "medium")
    score = max(0, 100 - high * 25 - med * 10 - sum(1 for i in issues if i["severity"] == "low") * 3)
    verdict = "PASS" if score >= 85 else "NEEDS WORK" if score >= 60 else "HIGH RISK"

    return {
        "url": url, "final_url": final, "reachable": True,
        "status": page["status"], "load_ms": ms,
        "redirects": len(page["redirects"]),
        "score": score, "verdict": verdict,
        "checks": checks, "issues": issues,
        "policy": policy,
    }


@app.post("/api/tech/analyze")
async def tech_analyze(url: str = Form(...), platform: str = Form("all")):
    if not url.strip():
        raise HTTPException(400, "URL is required")
    return await asyncio.to_thread(analyze_tech_page, url.strip(), platform)


# ---------------- Facebook Destination Verification ----------------

SHORTENER_DOMAINS = ["bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly",
                     "is.gd", "buff.ly", "rebrand.ly", "shorturl.at"]


def _domain_of(url: str) -> str:
    from urllib.parse import urlparse
    return urlparse(url if "://" in url else "https://" + url).netloc.lower()


def _has_link(html_lower: str, keywords) -> bool:
    for kw in keywords:
        if kw in html_lower:
            return True
    return False


@app.post("/api/fb/verify")
async def fb_verify(
    url: str = Form(...),
    ad_copy: str = Form(""),  # optional: the ad text pointing here
    ad_headline: str = Form(""),
):
    """End-to-end Facebook ad destination check, mapped to Meta policy areas."""
    url = url.strip()
    if not url:
        raise HTTPException(400, "URL is required")
    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    page = await asyncio.to_thread(_fetch_page, url)
    checks = []

    def check(area, name, ok, detail, policy_ref=""):
        checks.append({"area": area, "name": name, "ok": bool(ok),
                       "detail": detail, "policy": policy_ref})

    if not page["ok"]:
        check("Accessibility", "Page reachable", False,
              f"{page['error']} — Meta requires the destination to load for reviewers", "Destination must work")
        return {"url": url, "reachable": False, "score": 0,
                "verdict": "FAIL", "checks": checks}

    final = page["final_url"]
    html = page["html"]
    lower = html.lower()
    visible = _visible_text(html)
    src_domain = _domain_of(url)
    final_domain = _domain_of(final)

    # --- Accessibility ---
    check("Accessibility", "Page loads (HTTP 200)", page["status"] == 200,
          f"HTTP {page['status']}", "Destination must return 200")
    check("Accessibility", "HTTPS", final.startswith("https://"),
          "HTTPS ✓" if final.startswith("https://") else "Not HTTPS — security warning hurts trust", "Secure connection")
    check("Accessibility", "Load time < 3s", page["load_ms"] < 3000,
          f"{page['load_ms']}ms", "Slow pages increase bounce and review friction")

    # --- Redirects / domain consistency ---
    n_redir = len(page["redirects"])
    check("Redirects", "No excessive redirect chain", n_redir <= 2,
          f"{n_redir} redirect(s)" + (" — Meta flags long chains" if n_redir > 2 else ""),
          "Avoid unnecessary redirects")
    domain_match = src_domain == final_domain or src_domain.endswith("." + final_domain) or final_domain.endswith("." + src_domain)
    check("Redirects", "Final domain matches ad domain", domain_match,
          f"{src_domain} → {final_domain}" + ("" if domain_match else " — MISMATCH looks like cloaking/bait"),
          "Destination should match what the ad promises")
    is_short = any(d in src_domain for d in SHORTENER_DOMAINS)
    check("Redirects", "Not a URL shortener", not is_short,
          "URL shortener detected — Meta requires final destination visible" if is_short else "Direct URL",
          "Display URL must reflect destination")

    # --- Content / policy ---
    policy = _policy_scan(visible[:4000], "meta")
    prohibited = [f["category"] for f in policy["flags"] if f["severity"] == "prohibited"]
    check("Content", "No prohibited content on page", not prohibited,
          "; ".join(prohibited) if prohibited else "Clean",
        "Destination content must follow ad policies")

    # --- Required pages ---
    privacy_ok = _has_link(lower, ["privacy", "privacypolicy", "/privacy"])
    check("Required pages", "Privacy policy link", privacy_ok,
          "Found" if privacy_ok else "MISSING — Meta requires a privacy policy for all website ads",
          "Privacy policy required")
    contact_ok = _has_link(lower, ["contact", "support", "help", "about"])
    check("Required pages", "Contact / about info", contact_ok,
          "Found" if contact_ok else "MISSING — pages need identifiable business info",
          "Business info required")
    terms_ok = _has_link(lower, ["terms", "/terms", "conditions"])
    check("Required pages", "Terms of service", terms_ok,
          "Found" if terms_ok else "Not found (required for some verticals)", "Often required")

    # --- Ad-to-page consistency ---
    if ad_copy or ad_headline:
        ad_text = (ad_copy + " " + ad_headline).lower()
        page_words = set(re.findall(r"[a-z]{4,}", visible.lower()))
        ad_words = set(re.findall(r"[a-z]{4,}", ad_text))
        overlap = ad_words & page_words
        ratio = len(overlap) / max(1, len(ad_words))
        check("Consistency", "Ad copy matches page content", ratio > 0.15,
              f"{int(ratio*100)}% keyword overlap" + (" — weak match, reviewers check this" if ratio <= 0.15 else ""),
              "Landing page must deliver what the ad promises")
    else:
        check("Consistency", "Ad copy provided for match check", True,
              "Skipped — provide ad copy to enable", "")

    # --- Technical quality ---
    vp_ok = bool(re.search(r'<meta[^>]+name=["\']?viewport', lower))
    check("Technical", "Mobile viewport", vp_ok,
          "Present" if vp_ok else "Missing — mobile traffic renders poorly",
          "Mobile-friendly required")
    text_len = len(re.sub(r"<[^>]+>|\s+", "", html))
    check("Technical", "Sufficient content", text_len > 300,
          f"~{text_len} chars" + (" — thin content flagged" if text_len <= 300 else ""),
          "Substantive page expected")
    n_scripts = len(re.findall(r"<script", html, re.I))
    check("Technical", "Reasonable script count", n_scripts <= 15,
          f"{n_scripts} scripts", "Heavy pages slow review crawls")

    # --- Score ---
    fails = [c for c in checks if not c["ok"]]
    critical = [c for c in fails if c["area"] in ("Accessibility", "Redirects") or "MISSING" in c["detail"]]
    score = max(0, 100 - len(critical) * 25 - (len(fails) - len(critical)) * 10)
    verdict = "READY" if score >= 85 and not critical else "NEEDS FIXES" if score >= 50 else "HIGH RISK"

    return {
        "url": url, "final_url": final, "reachable": True,
        "score": score, "verdict": verdict,
        "checks": checks,
        "summary": {
            "passed": len(checks) - len(fails),
            "failed": len(fails),
            "critical": len(critical),
        },
    }


# ---------------- Funnel Consistency Checker ----------------
# Deep ad <-> page match: verifies the ad's headline, message, CTA,
# offer and claims are actually present on the destination page.

_FUNNEL_STOP = set("""the and for are was were with this that have has had
from your you our their they them will would can could about into over
under more most some such only also very just like get got make made
page site click here now new all any each other than then them these
those its it's""".split())


def _content_words(text: str) -> set:
    return {w for w in re.findall(r"[a-z]{4,}", text.lower())
            if w not in _FUNNEL_STOP}


def _strip_tags(fragment: str) -> str:
    return re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", fragment)).strip()


def _page_elements(html: str) -> dict:
    """Pull structured elements out of page HTML for matching."""
    title_m = re.search(r"<title[^>]*>([^<]+)</title>", html, re.I)
    headings = [_strip_tags(m) for m in
                re.findall(r"<h[12][^>]*>(.*?)</h[12]>", html, re.I | re.S)][:8]
    # CTA-ish elements: links/buttons with short text
    ctas = []
    for m in re.findall(r"<(?:a|button)\b[^>]*>(.*?)</(?:a|button)\s*>", html, re.I | re.S):
        t = _strip_tags(m)
        if 2 < len(t) < 60:
            ctas.append(t)
    meta_m = re.search(r'<meta[^>]+name=["\']description["\'][^>]+content=["\']([^"\']+)', html, re.I)
    return {
        "title": title_m.group(1).strip() if title_m else "",
        "meta_desc": meta_m.group(1).strip() if meta_m else "",
        "headings": [h for h in headings if h],
        "ctas": ctas[:20],
    }


def _word_hits(terms: set, haystack: str) -> tuple:
    """Return (matched, missing) content words, substring-tolerant."""
    hay = haystack.lower()
    matched, missing = [], []
    for w in sorted(terms):
        if w in hay:
            matched.append(w)
        else:
            missing.append(w)
    return matched, missing


@app.post("/api/funnel/check")
async def funnel_check(
    url: str = Form(...),
    headline: str = Form(""),
    primary_text: str = Form(""),
    description: str = Form(""),
    cta_text: str = Form(""),
    offer: str = Form(""),
):
    """Verify ad -> page consistency: every promise in the ad should be
    findable on the landing page. This is what reviewers check."""
    url = url.strip()
    if not url:
        raise HTTPException(400, "URL is required")
    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    page = await asyncio.to_thread(_fetch_page, url)
    if not page["ok"]:
        return {"url": url, "reachable": False, "error": page["error"],
                "score": 0, "verdict": "FAIL", "checks": []}

    html = page["html"]
    visible = _visible_text(html)
    els = _page_elements(html)
    page_all = " ".join([els["title"], els["meta_desc"], visible,
                         " ".join(els["headings"]), " ".join(els["ctas"])])
    headings_text = " ".join(els["headings"]) + " " + els["title"]
    cta_text_all = " ".join(els["ctas"])

    checks = []

    def check(name, ok, detail, weight=1):
        checks.append({"name": name, "ok": bool(ok), "detail": detail,
                       "weight": weight})

    ad_all = " ".join(x for x in [headline, primary_text, description] if x)
    ad_words = _content_words(ad_all)
    page_words = _content_words(visible)

    # 1. Headline -> H1/title match (strongest single signal)
    if headline.strip():
        h_words = _content_words(headline)
        if h_words:
            m, miss = _word_hits(h_words, headings_text or visible[:3000])
            ratio = len(m) / len(h_words)
            check("Headline matches page heading",
                  ratio >= 0.5,
                  f"{len(m)}/{len(h_words)} headline keywords on page "
                  f"({', '.join(miss[:5]) + ' missing' if miss else 'all present'})",
                  weight=3)

    # 2. Overall message match
    if ad_words:
        m, miss = _word_hits(ad_words, page_all)
        ratio = len(m) / len(ad_words)
        check("Ad message appears on page",
              ratio >= 0.25,
              f"{int(ratio*100)}% of ad keywords found on page"
              + (f" — missing: {', '.join(miss[:6])}" if miss else ""),
              weight=3)

    # 3. Offer / product terms
    if offer.strip():
        o_words = _content_words(offer)
        m, miss = _word_hits(o_words, page_all)
        ok = len(m) == len(o_words) or (o_words and len(m) / len(o_words) >= 0.6)
        check("Offer/product named on page", ok,
              "Offer terms found" if ok else
              f"Page never mentions: {', '.join(miss[:6])} — ad promises something the page doesn't deliver",
              weight=3)

    # 4. CTA match
    if cta_text.strip():
        c_words = _content_words(cta_text)
        if c_words:
            m, miss = _word_hits(c_words, cta_text_all or page_all)
            ratio = len(m) / len(c_words)
            check("CTA appears on page",
                  ratio >= 0.5 or cta_text_all == "",
                  (f"Page CTA text: '{cta_text_all[:80]}'" if cta_text_all else "No buttons/links found")
                  + ("" if ratio >= 0.5 else f" — ad CTA '{cta_text.strip()}' not found"),
                  weight=2)

    # 5. Concrete claims consistency (numbers, %, prices, 'free')
    claims = re.findall(r"\d+%|\$\d[\d,.]*|\bfree\b|\bguarantee[ds]?\b|"
                        r"\b\d+\s*(?:days?|hours?|minutes?)\b", ad_all, re.I)
    if claims:
        found = [c for c in set(x.lower() for x in claims)
                 if c in page_all.lower()]
        missing = [c for c in set(x.lower() for x in claims) if c not in page_all.lower()]
        # 'free'/'guarantee' need semantic match — check word variants
        still_missing = []
        for c in missing:
            stem = c.rstrip('s')
            if stem in page_all.lower():
                found.append(c)
            else:
                still_missing.append(c)
        check("Claims (price/%, free, guarantee) on page",
              not still_missing,
              "All claims reflected" if not still_missing else
              f"Ad claims not found on page: {', '.join(still_missing[:6])}",
              weight=2)

    # 6. Page has a clear primary CTA at all
    check("Page has call-to-action elements",
          len(els["ctas"]) >= 1,
          f"{len(els['ctas'])} link/button texts found"
          + ("" if els["ctas"] else " — no CTA detected, conversion path unclear"),
          weight=1)

    # Score: weighted pass ratio
    total_w = sum(c["weight"] for c in checks) or 1
    got_w = sum(c["weight"] for c in checks if c["ok"])
    score = int(100 * got_w / total_w)
    fails = [c for c in checks if not c["ok"]]
    critical = [c for c in fails if c["weight"] >= 3]
    verdict = "ALIGNED" if score >= 85 and not critical else \
              "PARTIAL MATCH" if score >= 55 else "MISMATCH"

    return {
        "url": url, "final_url": page["final_url"], "reachable": True,
        "score": score, "verdict": verdict,
        "page_title": els["title"], "page_headings": els["headings"][:5],
        "checks": checks,
        "summary": {"passed": len(checks) - len(fails), "failed": len(fails),
                    "critical": len(critical)},
    }


# ---------------- A/B Testing for Landers ----------------

def _ensure_ab_tables(conn):
    conn.execute("""CREATE TABLE IF NOT EXISTS ab_tests(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL,
        template TEXT DEFAULT 'hero',
        subhead TEXT DEFAULT '',
        bullets TEXT DEFAULT '',
        cta_text TEXT DEFAULT 'Get Started',
        dest_url TEXT DEFAULT '',
        color1 TEXT DEFAULT '#4f6ef7',
        color2 TEXT DEFAULT '#8b5cf6',
        bg TEXT DEFAULT 'gradient',
        footer TEXT DEFAULT '',
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )""")
    conn.execute("""CREATE TABLE IF NOT EXISTS ab_variants(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        test_id INTEGER NOT NULL,
        idx INTEGER NOT NULL,
        headline TEXT NOT NULL,
        subhead TEXT DEFAULT '',
        impressions INTEGER DEFAULT 0,
        conversions INTEGER DEFAULT 0
    )""")


@app.post("/api/ab/create")
async def ab_create(
    name: str = Form(...),
    template: str = Form("hero"),
    subhead: str = Form(""),
    variant_subheads: str = Form(""),  # optional per-variant subheads, newline aligned
    bullets: str = Form(""),
    cta_text: str = Form("Get Started"),
    dest_url: str = Form(...),
    color1: str = Form("#4f6ef7"),
    color2: str = Form("#8b5cf6"),
    bg: str = Form("gradient"),
    footer: str = Form(""),
    headlines: str = Form(...),  # one headline per line = one variant
):
    heads = [h.strip() for h in headlines.replace(",", "\n").split("\n") if h.strip()]
    if len(heads) < 2:
        raise HTTPException(400, "A/B test needs at least 2 headline variants")
    if len(heads) > 10:
        raise HTTPException(400, "Max 10 variants per test")
    subs = [s.strip() for s in variant_subheads.split("\n")]

    conn = db()
    _ensure_ab_tables(conn)
    cur = conn.execute(
        "INSERT INTO ab_tests(name,template,subhead,bullets,cta_text,dest_url,color1,color2,bg,footer) "
        "VALUES(?,?,?,?,?,?,?,?,?,?)",
        (name, template, subhead, bullets, cta_text, dest_url, color1, color2, bg, footer))
    test_id = cur.lastrowid
    for i, h in enumerate(heads):
        vs = subs[i] if i < len(subs) else ""
        conn.execute(
            "INSERT INTO ab_variants(test_id,idx,headline,subhead) VALUES(?,?,?,?)",
            (test_id, i, h, vs))
    conn.commit()
    conn.close()
    return {"test_id": test_id, "variants": len(heads),
            "url": f"/api/ab/{test_id}"}


def _pick_variant(conn, test_id: int):
    rows = conn.execute(
        "SELECT * FROM ab_variants WHERE test_id=? ORDER BY idx", (test_id,)).fetchall()
    if not rows:
        return None
    import random
    return random.choice(rows)


def _render_ab_page(test, variant) -> str:
    from urllib.parse import quote
    tracked = (f"/api/ab/{test['id']}/go?v={variant['idx']}"
               f"&to={quote(test['dest_url'], safe='')}")
    return render_lander(
        test["template"], variant["headline"],
        variant["subhead"] or test["subhead"],
        [b for b in test["bullets"].split("\n") if b.strip()],
        test["cta_text"], tracked, test["color1"], test["color2"],
        test["bg"], "", test["footer"])


@app.get("/api/ab/{test_id}")
async def ab_serve(test_id: int):
    conn = db()
    _ensure_ab_tables(conn)
    test = conn.execute("SELECT * FROM ab_tests WHERE id=?", (test_id,)).fetchone()
    variant = _pick_variant(conn, test_id) if test else None
    if test and variant:
        conn.execute("UPDATE ab_variants SET impressions=impressions+1 WHERE id=?",
                     (variant["id"],))
        conn.commit()
    conn.close()
    if not test or not variant:
        raise HTTPException(404, "Test not found")
    page = _render_ab_page(test, variant)
    return HTMLResponse(page)


@app.get("/api/ab/{test_id}/go")
async def ab_go(test_id: int, v: int, to: str):
    conn = db()
    _ensure_ab_tables(conn)
    conn.execute(
        "UPDATE ab_variants SET conversions=conversions+1 "
        "WHERE test_id=? AND idx=?", (test_id, v))
    conn.commit()
    conn.close()
    from fastapi.responses import RedirectResponse
    return RedirectResponse(to, status_code=302)


@app.get("/api/ab")
async def ab_list():
    conn = db()
    _ensure_ab_tables(conn)
    tests = conn.execute("SELECT * FROM ab_tests ORDER BY created_at DESC").fetchall()
    conn.close()
    return {"tests": [{"id": t["id"], "name": t["name"],
                       "url": f"/api/ab/{t['id']}",
                       "created_at": t["created_at"]} for t in tests]}


@app.get("/api/ab/{test_id}/results")
async def ab_results(test_id: int):
    conn = db()
    _ensure_ab_tables(conn)
    test = conn.execute("SELECT * FROM ab_tests WHERE id=?", (test_id,)).fetchone()
    variants = conn.execute(
        "SELECT * FROM ab_variants WHERE test_id=? ORDER BY idx", (test_id,)).fetchall()
    conn.close()
    if not test:
        raise HTTPException(404, "Test not found")
    rows = []
    for v in variants:
        imp, conv = v["impressions"], v["conversions"]
        rows.append({
            "idx": v["idx"], "headline": v["headline"], "subhead": v["subhead"],
            "impressions": imp, "conversions": conv,
            "rate": round(conv / imp * 100, 2) if imp else 0.0,
        })
    # two-proportion z-test between top two variants (rough significance flag)
    significance = None
    with_data = [r for r in rows if r["impressions"] >= 30]
    if len(with_data) >= 2:
        with_data.sort(key=lambda r: -r["rate"])
        a, b = with_data[0], with_data[1]
        p_pool = (a["conversions"] + b["conversions"]) / (a["impressions"] + b["impressions"])
        se = (p_pool * (1 - p_pool) * (1 / a["impressions"] + 1 / b["impressions"])) ** 0.5
        if se > 0:
            z = abs(a["rate"] / 100 - b["rate"] / 100) / se
            significance = {"leader": a["idx"], "z": round(z, 2),
                            "significant": z > 1.96}
    return {"test": {"id": test["id"], "name": test["name"],
                     "url": f"/api/ab/{test['id']}"},
            "variants": rows, "significance": significance}


# ---------------- Meta Conversions API (CAPI) ----------------

@app.post("/api/capi/event")
async def capi_event(
    pixel_id: str = Form(...),
    access_token: str = Form(...),
    event_name: str = Form("Lead"),
    event_id: str = Form(""),
    event_source_url: str = Form(""),
    email: str = Form(""),
    phone: str = Form(""),
    client_ip: str = Form(""),
    client_ua: str = Form(""),
    custom_data: str = Form("{}"),  # JSON string
    test_event_code: str = Form(""),
):
    """Send a server-side conversion event to Meta's Conversions API.
    Fully policy-compliant — this is Meta's official S2S channel."""
    import urllib.parse
    import urllib.request

    def sha256(s: str) -> str:
        return hashlib.sha256(s.strip().lower().encode()).hexdigest() if s else ""

    user_data = {}
    if email:
        user_data["em"] = [sha256(email)]
    if phone:
        digits = "".join(c for c in phone if c.isdigit())
        if digits:
            user_data["ph"] = [sha256(digits)]
    if client_ip:
        user_data["client_ip_address"] = client_ip
    if client_ua:
        user_data["client_user_agent"] = client_ua

    try:
        cd = _json.loads(custom_data) if custom_data else {}
    except _json.JSONDecodeError:
        raise HTTPException(400, "custom_data must be valid JSON")

    event = {
        "event_name": event_name,
        "event_time": int(_time.time()),
        "action_source": "website",
        "user_data": user_data,
        "custom_data": cd,
    }
    if event_id:
        event["event_id"] = event_id
    if event_source_url:
        event["event_source_url"] = event_source_url

    url = f"https://graph.facebook.com/v19.0/{pixel_id}/events"
    params = {"access_token": access_token, "data": _json.dumps([event])}
    if test_event_code:
        params["test_event_code"] = test_event_code
    body = urllib.parse.urlencode(params).encode()
    req = urllib.request.Request(url, data=body, method="POST",
                                 headers={"Content-Type": "application/x-www-form-urlencoded"})
    try:
        resp = await asyncio.to_thread(urllib.request.urlopen, req, timeout=30)
        with resp:
            result = _json.loads(resp.read())
        return {"sent": True, "response": result}
    except urllib.error.HTTPError as e:
        detail = e.read().decode()[:400]
        raise HTTPException(502, f"Meta API error {e.code}: {detail}")
    except Exception as e:
        raise HTTPException(502, f"CAPI request failed: {e}")


# ---------------- Link Shortener + Postbacks ----------------

def _ensure_links_table(conn):
    conn.execute("""CREATE TABLE IF NOT EXISTS links(
        slug TEXT PRIMARY KEY,
        dest_url TEXT NOT NULL,
        title TEXT DEFAULT '',
        description TEXT DEFAULT '',
        image_url TEXT DEFAULT '',
        postback_url TEXT DEFAULT '',
        clicks INTEGER DEFAULT 0,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )""")


def _fire_postback(template_url: str, clickid: str, slug: str):
    """Fire-and-forget server-side postback. Supports {clickid} and {slug} tokens."""
    import threading
    import urllib.request
    url = (template_url.replace("{clickid}", clickid)
                     .replace("{slug}", slug))
    def _send():
        try:
            urllib.request.urlopen(url, timeout=10).read()
        except Exception:
            pass
    threading.Thread(target=_send, daemon=True).start()


@app.post("/api/links")
async def create_link(
    dest_url: str = Form(...),
    title: str = Form(""),
    description: str = Form(""),
    image_url: str = Form(""),
    postback_url: str = Form(""),  # e.g. https://tracker.com/postback?cid={clickid}
    slug: str = Form(""),
):
    import re
    import secrets
    if not slug:
        slug = secrets.token_urlsafe(5).replace("-", "").replace("_", "")[:8]
    slug = re.sub(r"[^a-zA-Z0-9_-]", "", slug)[:32] or secrets.token_hex(4)
    conn = db()
    _ensure_links_table(conn)
    try:
        conn.execute(
            "INSERT INTO links(slug,dest_url,title,description,image_url,postback_url) "
            "VALUES(?,?,?,?,?,?)",
            (slug, dest_url, title, description, image_url, postback_url))
        conn.commit()
    except sqlite3.IntegrityError:
        conn.close()
        raise HTTPException(409, f"Slug '{slug}' already exists")
    conn.close()
    return {"slug": slug, "url": f"/go/{slug}"}


@app.get("/api/links")
async def list_links():
    conn = db()
    _ensure_links_table(conn)
    rows = conn.execute("SELECT * FROM links ORDER BY created_at DESC").fetchall()
    conn.close()
    return {"links": [dict(r) for r in rows]}


@app.delete("/api/links/{slug}")
async def delete_link(slug: str):
    conn = db()
    _ensure_links_table(conn)
    conn.execute("DELETE FROM links WHERE slug=?", (slug,))
    conn.commit()
    conn.close()
    return {"deleted": slug}


@app.get("/go/{slug}")
async def go_link(slug: str):
    import json
    conn = db()
    _ensure_links_table(conn)
    row = conn.execute("SELECT * FROM links WHERE slug=?", (slug,)).fetchone()
    if not row:
        conn.close()
        raise HTTPException(404, "Link not found")
    conn.execute("UPDATE links SET clicks=clicks+1 WHERE slug=?", (slug,))
    conn.commit()
    conn.close()
    clickid = uuid.uuid4().hex[:12]
    if row["postback_url"]:
        _fire_postback(row["postback_url"], clickid, slug)
    title = _esc(row["title"] or "Redirecting...")
    desc = _esc(row["description"])
    img = _esc(row["image_url"])
    dest = _esc(row["dest_url"])
    og_img = f'<meta property="og:image" content="{img}">' if img else ""
    page = f"""<!DOCTYPE html>
<html><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title}</title>
<meta property="og:title" content="{title}">
<meta property="og:description" content="{desc}">
<meta property="og:type" content="website">
{og_img}
<meta http-equiv="refresh" content="2;url={dest}">
</head><body style="font-family:sans-serif;text-align:center;padding:60px 20px">
<p>Redirecting...</p>
<p><a href="{dest}" style="color:#4f6ef7">Click here if not redirected</a></p>
<script>setTimeout(function(){{location.replace({json.dumps(row['dest_url'])})}},1200)</script>
</body></html>"""
    return HTMLResponse(page)


# ---------------- Color Tools ----------------

def hex_to_hsl(h: str):
    r, g, b = [c / 255 for c in hex_to_rgb(h)]
    mx, mn = max(r, g, b), min(r, g, b)
    l = (mx + mn) / 2
    if mx == mn:
        return 0.0, 0.0, l
    d = mx - mn
    s = d / (2 - mx - mn) if l > 0.5 else d / (mx + mn)
    if mx == r:
        hue = ((g - b) / d + (6 if g < b else 0)) / 6
    elif mx == g:
        hue = ((b - r) / d + 2) / 6
    else:
        hue = ((r - g) / d + 4) / 6
    return hue * 360, s, l


def hsl_to_hex(h, s, l):
    c = (1 - abs(2 * l - 1)) * s
    x = c * (1 - abs((h / 60) % 2 - 1))
    m = l - c / 2
    hp = h / 60
    if hp < 1: r1, g1, b1 = c, x, 0
    elif hp < 2: r1, g1, b1 = x, c, 0
    elif hp < 3: r1, g1, b1 = 0, c, x
    elif hp < 4: r1, g1, b1 = 0, x, c
    elif hp < 5: r1, g1, b1 = x, 0, c
    else: r1, g1, b1 = c, 0, x
    return "#{:02x}{:02x}{:02x}".format(
        int((r1 + m) * 255), int((g1 + m) * 255), int((b1 + m) * 255))


def luminance(h: str) -> float:
    def lin(c):
        c = c / 255
        return c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4
    r, g, b = hex_to_rgb(h)
    return 0.2126 * lin(r) + 0.7152 * lin(g) + 0.0722 * lin(b)


def contrast_ratio(h1: str, h2: str) -> float:
    l1, l2 = luminance(h1), luminance(h2)
    hi, lo = max(l1, l2), min(l1, l2)
    return (hi + 0.05) / (lo + 0.05)


@app.post("/api/color/palette")
async def extract_palette(file: UploadFile = File(...), count: int = Form(6)):
    data = await file.read()
    try:
        img = Image.open(io.BytesIO(data)).convert("RGB")
    except Exception:
        raise HTTPException(400, "Invalid image file")
    count = max(2, min(count, 12))
    try:
        q = img.quantize(colors=count, method=Image.Quantize.MEDIANCUT)
        pal = q.getpalette()[: count * 3]
        out = ["#{:02x}{:02x}{:02x}".format(pal[i], pal[i + 1], pal[i + 2])
               for i in range(0, len(pal), 3)]
        # sort by frequency (most common first)
        hist = q.histogram()
        colors = q.getcolors()
        order = {idx: -count_ for count_, idx in colors}
        out = [out[i] for i in sorted(range(len(out)), key=lambda i: order.get(i, 0))]
    except Exception:
        palette = ColorThief(io.BytesIO(data))
        out = []
        for _ in range(count):
            try:
                rgb = palette.get_color(quality=10)
                out.append("#{:02x}{:02x}{:02x}".format(*rgb))
            except Exception:
                break
    return {"palette": out, "width": img.width, "height": img.height}


@app.post("/api/color/harmony")
async def color_harmony(base: str = Form(...), scheme: str = Form("complementary")):
    try:
        h, s, l = hex_to_hsl(base)
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(400, "Invalid hex color")
    offsets = {
        "complementary": [0, 180],
        "analogous": [-30, 0, 30],
        "triadic": [0, 120, 240],
        "split-complementary": [0, 150, 210],
        "tetradic": [0, 90, 180, 270],
        "monochromatic": [0],
    }
    scheme = offsets.get(scheme, offsets["complementary"])
    result = []
    if scheme == offsets["monochromatic"]:
        for dl in (0.15, 0.3, -0.15, -0.3):
            result.append(hsl_to_hex(h, s, max(0.05, min(0.95, l + dl))))
    else:
        for off in scheme:
            result.append(hsl_to_hex((h + off) % 360, s, l))
    result.insert(0, base.lower())
    return {"base": base.lower(), "scheme": scheme, "colors": result}


@app.post("/api/color/contrast")
async def check_contrast(fg: str = Form(...), bg: str = Form(...)):
    try:
        ratio = contrast_ratio(fg, bg)
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(400, "Invalid hex colors")
    wcag = "AAA" if ratio >= 7 else "AA" if ratio >= 4.5 else "FAIL"
    large = "PASS" if ratio >= 3 else "FAIL"
    return {"ratio": round(ratio, 2), "wcag_normal": wcag, "wcag_large": large}


@app.get("/api/gradients")
async def list_gradients():
    return GRADIENTS


app.mount("/", StaticFiles(directory=os.path.join(os.path.dirname(__file__), "static"), html=True), name="static")


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="127.0.0.1", port=8000)
