"""Static responses served by the beacon."""

from __future__ import annotations

import base64
import html

# 1x1 transparent PNG and GIF.
PNG_1X1 = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNkYAAAAAYAAjCB0C8AAAAASUVORK5CYII="
)
GIF_1X1 = base64.b64decode("R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7")

NOT_FOUND = (
    "<html>\r\n<head><title>404 Not Found</title></head>\r\n<body>\r\n"
    "<center><h1>404 Not Found</h1></center>\r\n<hr><center>nginx</center>\r\n</body>\r\n</html>\r\n"
)

_LOGIN = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{product} - Sign in</title>
<style>
 body{{font-family:Segoe UI,Arial,sans-serif;background:#f3f4f6;margin:0}}
 .box{{max-width:360px;margin:12vh auto;background:#fff;padding:32px;border:1px solid #d1d5db;border-radius:6px}}
 h1{{font-size:20px;margin:0 0 4px}} p.sub{{color:#6b7280;margin:0 0 24px;font-size:13px}}
 label{{display:block;font-size:13px;margin:12px 0 4px}}
 input{{width:100%;padding:8px;border:1px solid #9ca3af;border-radius:4px;box-sizing:border-box}}
 button{{margin-top:20px;width:100%;padding:10px;background:#1f4e79;color:#fff;border:0;border-radius:4px}}
 .err{{color:#b91c1c;font-size:13px;margin-top:12px}} .foot{{color:#9ca3af;font-size:11px;margin-top:24px}}
</style>
</head>
<body>
<div class="box">
<h1>{product}</h1>
<p class="sub">Authorised personnel only</p>
<form method="post" action="{action}" autocomplete="off">
<label for="u">Username</label><input id="u" name="username" type="text">
<label for="p">Password</label><input id="p" name="password" type="password">
<button type="submit">Sign in</button>
</form>
{error}
<div class="foot">Version 4.2.17 &middot; build 2291</div>
</div>
</body>
</html>
"""


def login_page(product: str, action: str, error: bool = False) -> str:
    err = '<div class="err">Invalid username or password.</div>' if error else ""
    return _LOGIN.format(product=html.escape(product), action=html.escape(action, quote=True), error=err)
