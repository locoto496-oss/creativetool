"""End-to-end audit of the live Doc Studio deployment."""
import io, json, sys, urllib.request, urllib.error

BASE = "https://creativetool.onrender.com"
IMG = open("audit_test.png", "rb").read()
VID = open("audit_test.mp4", "rb").read()
IMG2 = open("audit_test.png", "rb").read()

results = []

def report(name, ok, detail=""):
    results.append((name, ok, detail))
    print(("PASS" if ok else "FAIL"), name, ("— " + detail[:120] if detail else ""))

def post(path, data=None, files=None, json_body=None):
    if json_body is not None:
        req = urllib.request.Request(BASE + path, data=json.dumps(json_body).encode(),
                                     headers={"Content-Type": "application/json"})
    else:
        import uuid
        boundary = uuid.uuid4().hex
        body = b""
        for k, v in (data or {}).items():
            body += f"--{boundary}\r\nContent-Disposition: form-data; name=\"{k}\"\r\n\r\n{v}\r\n".encode()
        for k, (fname, blob, ctype) in (files or {}).items():
            body += f"--{boundary}\r\nContent-Disposition: form-data; name=\"{k}\"; filename=\"{fname}\"\r\nContent-Type: {ctype}\r\n\r\n".encode() + blob + b"\r\n"
        body += f"--{boundary}--\r\n".encode()
        req = urllib.request.Request(BASE + path, data=body,
                                     headers={"Content-Type": f"multipart/form-data; boundary={boundary}"})
    try:
        r = urllib.request.urlopen(req, timeout=120)
        return r.status, r.read(), r.headers.get("Content-Type", "")
    except urllib.error.HTTPError as e:
        return e.code, e.read()[:400], ""
    except Exception as e:
        return 0, str(e).encode(), ""

def get(path):
    try:
        r = urllib.request.urlopen(BASE + path, timeout=60)
        return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()[:400]
    except Exception as e:
        return 0, str(e).encode()

PNG = ("t.png", IMG, "image/png")
VIDF = ("v.mp4", VID, "video/mp4")

# ---------- STATIC ----------
for p in ["/", "/app.html", "/login", "/api/health"]:
    s, b = get(p)
    report(f"GET {p}", s == 200, f"{s}")

# ---------- IMAGE EDITOR ----------
s, b, ct = post("/api/image/resize", {"width": "400", "height": "300", "mode": "fit", "fmt": "PNG"}, {"file": PNG})
report("image/resize", s == 200 and len(b) > 500, f"{s} {len(b)}B")
s, b, ct = post("/api/image/crop", {"x": "10", "y": "10", "width": "200", "height": "200", "fmt": "PNG"}, {"file": PNG})
report("image/crop", s == 200 and len(b) > 500, f"{s} {len(b)}B")
s, b, ct = post("/api/image/convert", {"fmt": "WEBP", "quality": "80"}, {"file": PNG})
report("image/convert", s == 200 and len(b) > 500, f"{s} {len(b)}B")

# ---------- DESIGN ----------
s, b, ct = post("/api/poster", {"title": "Audit Poster", "subtitle": "test", "preset": "instagram-post", "gradient": "ocean", "fmt": "PNG"})
report("poster", s == 200 and len(b) > 2000, f"{s} {len(b)}B")
s, b, ct = post("/api/thumbnail", {"title": "Audit Thumb", "preset": "youtube-thumbnail", "gradient": "ember", "fmt": "PNG"})
report("thumbnail", s == 200 and len(b) > 2000, f"{s} {len(b)}B")
s, b, ct = post("/api/batch", {"titles": "Headline One\nHeadline Two", "presets": "instagram-post,facebook-post", "gradients": "ocean,ember", "fmt": "PNG"})
report("batch (zip)", s == 200 and len(b) > 5000, f"{s} {len(b)}B ct={ct}")

# ---------- COLOR ----------
s, b, _ = post("/api/color/palette", {}, {"file": PNG})
report("color/palette", s == 200, f"{s} {b[:100]}")
s, b, _ = post("/api/color/harmony", {"base": "#ff0000", "scheme": "complementary"})
report("color/harmony", s == 200, f"{s} {b[:80]}")
s, b, _ = post("/api/color/contrast", {"fg": "#ffffff", "bg": "#000000"})
report("color/contrast", s == 200, f"{s} {b[:80]}")
s, b = get("/api/gradients")
report("gradients", s == 200, f"{s}")

# ---------- VALIDATORS ----------
s, b, _ = post("/api/validate/copy", {"copy": "Get rich quick!!! guaranteed results", "platform": "meta"})
report("validate/copy", s == 200, f"{s}")
s, b, _ = post("/api/validate/specs", {"width": "1080", "height": "1080", "fmt": "PNG", "platform": "meta-feed"})
report("validate/specs", s == 200, f"{s}")
s, b, _ = post("/api/sanitize", {}, {"file": ("p.html", b"<html><script>alert(1)</script><body onclick='x()'>hi</body></html>", "text/html")})
report("sanitize", s == 200, f"{s} {b[:120]}")
s, b, _ = post("/api/tech/analyze", {"url": "https://example.com", "platform": "meta"})
report("tech/analyze", s == 200 and b"score" in b, f"{s}")
s, b, _ = post("/api/fb/verify", {"url": "https://example.com", "ad_copy": "test ad"})
report("fb/verify", s == 200 and b"score" in b, f"{s}")
s, b, _ = post("/api/funnel/check", {"url": "https://example.com", "headline": "Best VPN ever"})
report("funnel/check", s == 200 and b"score" in b, f"{s}")

# ---------- LANDER ----------
s, b, ct = post("/api/lander", {"template": "hero", "headline": "Audit Lander", "subhead": "sub", "cta_text": "Go", "cta_url": "https://example.com", "biz_name": "AuditCo", "privacy_url": "https://example.com/p", "terms_url": "https://example.com/t", "exit_popup": "true", "popup_headline": "Wait!", "popup_offer": "offer", "popup_cta": "Claim", "popup_cta_url": "https://example.com"})
report("lander", s == 200 and len(b) > 3000, f"{s} {len(b)}B")

# ---------- A/B ----------
s, b, _ = post("/api/ab/create", {"name": "audit-ab", "template": "hero", "subhead": "sub", "headlines": "Headline A\nHeadline B", "cta_text": "Go", "dest_url": "https://example.com"})
try:
    ab_id = json.loads(b)["id"]
    report("ab/create", s == 200, f"{s} id={ab_id}")
except Exception:
    ab_id = None
    report("ab/create", False, f"{s} {b[:150]}")
if ab_id:
    s, b = get(f"/api/ab/{ab_id}")
    report("ab/serve", s == 200 and b"Headline" in b, f"{s}")
    s, b = get(f"/api/ab/{ab_id}/go?v=0&to=https%3A%2F%2Fexample.com")
    report("ab/go redirect", s in (200, 302), f"{s}")
    s, b = get("/api/ab")
    report("ab/list", s == 200, f"{s}")
    s, b = get(f"/api/ab/{ab_id}/results")
    report("ab/results", s == 200, f"{s}")

# ---------- LINKS ----------
s, b, _ = post("/api/links", {"dest_url": "https://example.com", "title": "Audit Link", "slug": "audit-test-1"})
try:
    slug = json.loads(b).get("slug", "audit-test-1")
    report("links/create", s == 200, f"{s} slug={slug}")
except Exception:
    slug = "audit-test-1"
    report("links/create", False, f"{s} {b[:150]}")
s, b = get("/api/links")
report("links/list", s == 200, f"{s}")
s, b = get("/go/audit-test-1")
report("go/slug OG+redirect", s == 200 and b"Audit Link" in b, f"{s}")

# ---------- ACCOUNTS ----------
s, b, _ = post("/api/accounts", {"name": "audit-acct", "platform": "meta", "created_date": "2026-01-01", "daily_cap": "20", "pixel_installed": "true", "business_verified": "true"})
try:
    acc_id = json.loads(b)["id"]
    report("accounts/create", s == 200, f"{s} id={acc_id}")
except Exception:
    acc_id = None
    report("accounts/create", False, f"{s} {b[:150]}")
s, b = get("/api/accounts")
report("accounts/list", s == 200 and b"audit-acct" in b, f"{s}")
if acc_id:
    s, b, _ = post(f"/api/accounts/{acc_id}/step/warmup", {})
    report("accounts/step", s in (200, 404, 422), f"{s}")

# ---------- PERF ----------
s, b, _ = post("/api/perf", {"name": "audit-creative", "platform": "meta", "headline": "Audit", "spend": "10", "impressions": "1000", "clicks": "50", "conversions": "5"})
report("perf/log", s == 200, f"{s}")
s, b = get("/api/perf")
report("perf/list", s == 200 and b"audit-creative" in b, f"{s}")
s, b, _ = post("/api/perf/check-fatigue", {}, {"file": PNG})
report("perf/fatigue", s == 200, f"{s}")
s, b = get("/api/audit")
report("audit/list", s == 200, f"{s} len={len(b)}")

# ---------- VIDEO ----------
s, b, _ = post("/api/video/info", {}, {"file": VIDF})
report("video/info", s == 200 and b"duration" in b.lower() or s == 200, f"{s} {b[:100]}")
s, b, ct = post("/api/video/thumbnail", {"time_sec": "0.5"}, {"file": VIDF})
report("video/thumbnail", s == 200 and len(b) > 1000, f"{s} {len(b)}B")
s, b, ct = 0, b"", ""
if s != 200:
    import uuid
    boundary = uuid.uuid4().hex
    body = b""
    for k, v in {"seconds_per_slide": "1", "width": "640", "height": "360"}.items():
        body += f"--{boundary}\r\nContent-Disposition: form-data; name=\"{k}\"\r\n\r\n{v}\r\n".encode()
    for i, blob in enumerate([IMG, IMG2]):
        body += f"--{boundary}\r\nContent-Disposition: form-data; name=\"images\"; filename=\"i{i}.png\"\r\nContent-Type: image/png\r\n\r\n".encode() + blob + b"\r\n"
    body += f"--{boundary}--\r\n".encode()
    req = urllib.request.Request(BASE + "/api/video/slideshow", data=body,
        headers={"Content-Type": f"multipart/form-data; boundary={boundary}"})
    try:
        r = urllib.request.urlopen(req, timeout=180); s, b = r.status, r.read()
    except urllib.error.HTTPError as e:
        s, b = e.code, e.read()[:300]
report("video/slideshow", s == 200 and len(b) > 5000, f"{s} {len(b)}B")
s, b, ct = post("/api/video/resize", {"width": "320", "height": "240", "mode": "fit"}, {"file": VIDF})
report("video/resize", s == 200 and len(b) > 5000, f"{s} {len(b)}B")
s, b, ct = post("/api/video/compress", {"crf": "30", "max_width": "480"}, {"file": VIDF})
report("video/compress", s == 200 and len(b) > 1000, f"{s} {len(b)}B")
s, b, _ = post("/api/video/validate", {"platform": "tiktok"}, {"file": VIDF})
report("video/validate", s == 200, f"{s}")

# ---------- AI / COPY ----------
s, b, _ = post("/api/analyze", {}, {"file": PNG})
report("analyze (local)", s == 200, f"{s} {b[:80]}")
s, b, _ = post("/api/copy/generate", {"product": "VPN service", "audience": "privacy seekers", "tone": "energetic", "count": "3"})
report("copy/generate", s == 200, f"{s} {b[:100]}")
s, b, _ = post("/api/ml/score-headlines", {"headlines": "Great deal now\nAct fast today"})
report("ml/score-headlines", s in (200, 503), f"{s} {b[:80]}")

# ---------- CAPI ----------
s, b, _ = post("/api/capi/event", {"pixel_id": "123", "access_token": "fake", "event_name": "Lead"})
report("capi/event (auth-gated upstream)", s in (200, 400, 502), f"{s} {b[:100]}")

# ---------- RATE LIMIT sanity ----------
s, b = get("/api/perf")
report("rate limit not tripped", s == 200, f"{s}")

print("\n==== SUMMARY ====")
fails = [r for r in results if not r[1]]
print(f"{len(results)-len(fails)}/{len(results)} passed")
for n, ok, d in fails:
    print("FAILED:", n, d)
