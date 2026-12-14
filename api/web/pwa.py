"""Installable app: the web app manifest and the service worker, both served from the site root so the worker's scope
is the whole site. The worker keeps only static files (/static/, versioned URLs) and the offline page. A signed-in page,
API data or anything else is never stored on the device: those requests go straight to the network, and a page that
can't load offline shows the offline page. Each release is a new worker that deletes the previous release's cache."""
from __future__ import annotations

import json

from fastapi import FastAPI, Request
from fastapi.responses import Response

from api.core.config import get_settings
from api.web.assets import static_url

ICONS = [{"src": "/static/img/icon-192.png", "sizes": "192x192", "type": "image/png"},
         {"src": "/static/img/icon-512.png", "sizes": "512x512", "type": "image/png"},
         {"src": "/static/img/icon-maskable-512.png", "sizes": "512x512", "type": "image/png", "purpose": "maskable"}]
OFFLINE = "/static/offline.html"
MAX_ENTRIES = 300


def manifest(title: str) -> dict:
    name = (title or "open-ctem").strip()[:60] or "open-ctem"
    return {"name": name, "short_name": name[:24], "id": "/", "start_url": "/", "scope": "/", "display": "standalone",
            "background_color": "#0A1324", "theme_color": "#0A1324", "icons": ICONS}


def worker(version: str) -> str:
    pre = [OFFLINE, "/static/css/offline.css", *[i["src"] for i in ICONS],
           static_url("css/style.css"), static_url("css/components.css")]
    return f"""'use strict';
// open-ctem service worker {version}: static files and the offline page only; nothing signed-in is ever stored.
const CACHE = 'ctem-static-' + {json.dumps(version)};
const PRE = {json.dumps(pre)};
const OFFLINE = {json.dumps(OFFLINE)};
const MAX = {MAX_ENTRIES};
self.addEventListener('install', e => {{
  e.waitUntil(caches.open(CACHE).then(c => c.addAll(PRE)).then(() => self.skipWaiting()));
}});
self.addEventListener('activate', e => {{
  e.waitUntil(caches.keys().then(ks => Promise.all(ks.filter(k => k !== CACHE).map(k => caches.delete(k))))
    .then(() => self.clients.claim()));
}});
self.addEventListener('message', e => {{
  if (e.data === 'clear') e.waitUntil(caches.keys().then(ks => Promise.all(ks.map(k => caches.delete(k)))));
}});
async function trim(c) {{
  const ks = await c.keys();
  for (let i = 0; i < ks.length - MAX; i++) await c.delete(ks[i]);
}}
self.addEventListener('fetch', e => {{
  const r = e.request;
  if (r.method !== 'GET') return;
  const u = new URL(r.url);
  if (u.origin !== self.location.origin) return;
  if (r.mode === 'navigate') {{
    // pages always come from the server, never from this device; offline, the offline page
    e.respondWith(fetch(r).catch(() => caches.match(OFFLINE)));
    return;
  }}
  if (!u.pathname.startsWith('/static/')) return;   // API data, uploads, exports, branding: straight to the network
  e.respondWith(caches.open(CACHE).then(async c => {{
    const hit = await c.match(r);
    if (hit) return hit;
    const res = await fetch(r);
    if (res.ok && res.type === 'basic') {{ c.put(r, res.clone()); trim(c); }}
    return res;
  }}));
}});
"""


def install(app: FastAPI, branding) -> None:
    """branding: async (db) -> dict, the organization's branding (its title names the app)."""
    from fastapi import Depends

    from api.core.db import get_session

    @app.get("/manifest.webmanifest", include_in_schema=False)
    async def web_manifest(db=Depends(get_session)):
        title = (await branding(db)).get("title") or "open-ctem"
        return Response(json.dumps(manifest(str(title))), media_type="application/manifest+json",
                        headers={"Cache-Control": "public, max-age=3600"})

    @app.get("/sw.js", include_in_schema=False)
    async def service_worker(request: Request):
        return Response(worker(get_settings().app_version), media_type="text/javascript",
                        headers={"Cache-Control": "no-cache", "Service-Worker-Allowed": "/"})
