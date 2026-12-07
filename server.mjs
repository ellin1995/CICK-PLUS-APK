import { createCipheriv, createDecipheriv, createHash, randomBytes } from "node:crypto";
import { createServer } from "node:http";
import { Readable } from "node:stream";
import { pipeline } from "node:stream/promises";

const port = Number(process.env.PORT || 10000);
const cache = new Map();
const requestBuckets = new Map();
const maxRequestsPerMinute = 180;
const allowedExtensions = new Set(["m3u8", "mp4", "m4v", "mkv", "avi", "ts", "mpg", "mpeg"]);
const uuidPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const viewerSessions = new Map();

function providerConfig() {
  const baseUrl = process.env.XTREAM_BASE_URL?.trim();
  const username = process.env.XTREAM_USERNAME;
  const password = process.env.XTREAM_PASSWORD;
  const proxySecret = process.env.RENDER_PROXY_SECRET;
  if (!baseUrl || !username || !password || !proxySecret) {
    throw new Error("Render environment is missing Xtream provider settings.");
  }
  const parsed = new URL(baseUrl);
  if (!["http:", "https:"].includes(parsed.protocol) || parsed.username || parsed.password
    || parsed.pathname !== "/" || parsed.search || parsed.hash) {
    throw new Error("XTREAM_BASE_URL must be the provider HTTP(S) origin without credentials or path.");
  }
  if (parsed.protocol === "http:" && process.env.ALLOW_INSECURE_PROVIDER_HTTP !== "true") {
    throw new Error("HTTP provider connections must be explicitly enabled in Render.");
  }
  if (proxySecret.length < 32) {
    throw new Error("RENDER_PROXY_SECRET must contain at least 32 characters.");
  }
  const allowedHosts = new Set([
    parsed.host.toLowerCase(),
    ...(process.env.MEDIA_ALLOWED_HOSTS || "")
      .split(",")
      .map((host) => host.trim().toLowerCase())
      .filter(Boolean)
  ]);
  return {
    baseUrl: parsed,
    username,
    password,
    cipherKey: createHash("sha256").update(proxySecret).digest(),
    allowedHosts
  };
}

function setCors(response) {
  response.setHeader("Access-Control-Allow-Origin", "*");
  response.setHeader("Access-Control-Allow-Methods", "GET, HEAD, POST, OPTIONS");
  response.setHeader("Access-Control-Allow-Headers", "Range, Content-Type");
  response.setHeader("Access-Control-Expose-Headers", "Content-Length, Content-Range, Accept-Ranges, Content-Disposition");
}

function sendJson(response, status, value) {
  response.writeHead(status, { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" });
  response.end(JSON.stringify(value));
}

function checkRateLimit(request) {
  const key = request.headers["x-forwarded-for"]?.split(",")[0].trim() || request.socket.remoteAddress || "unknown";
  const now = Date.now();
  for (const [storedKey, bucket] of requestBuckets) {
    if (bucket.resetAt <= now) requestBuckets.delete(storedKey);
  }
  const current = requestBuckets.get(key);
  if (!current || current.resetAt <= now) {
    requestBuckets.set(key, { count: 1, resetAt: now + 60_000 });
    return true;
  }
  current.count += 1;
  return current.count <= maxRequestsPerMinute;
}

function safeNumberId(value) {
  return /^\d{1,20}$/.test(value);
}

function safeExtension(value, fallback = "mp4") {
  const extension = (value || fallback).replace(/^\./, "").toLowerCase();
  return allowedExtensions.has(extension) ? extension : null;
}

function allowedMediaUrl(url, config) {
  if (!["http:", "https:"].includes(url.protocol) || url.username || url.password) return false;
  return config.allowedHosts.has(url.host.toLowerCase());
}

async function fetchWithRedirects(url, init, config, redirects = 0) {
  if (!allowedMediaUrl(url, config)) throw new Error("Provider returned a URL outside the configured host allowlist.");
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 25_000);
  let response;
  try {
    response = await fetch(url, { ...init, signal: controller.signal, redirect: "manual" });
  } finally {
    clearTimeout(timeout);
  }
  if ([301, 302, 303, 307, 308].includes(response.status)) {
    if (redirects >= 4) throw new Error("Provider exceeded the redirect limit.");
    const location = response.headers.get("location");
    if (!location) throw new Error("Provider returned an invalid redirect.");
    return fetchWithRedirects(new URL(location, url), init, config, redirects + 1);
  }
  return response;
}

function providerApiUrl(config, parameters) {
  const url = new URL("player_api.php", config.baseUrl);
  url.searchParams.set("username", config.username);
  url.searchParams.set("password", config.password);
  for (const [key, value] of Object.entries(parameters)) url.searchParams.set(key, String(value));
  return url;
}

async function providerJson(config, parameters) {
  const key = JSON.stringify(parameters);
  const cached = cache.get(key);
  if (cached && cached.expiresAt > Date.now()) return cached.value;

  const response = await fetchWithRedirects(
    providerApiUrl(config, parameters),
    { headers: { Accept: "application/json", "User-Agent": "KickPlus/1.0" } },
    config
  );
  if (!response.ok) throw new Error(`Provider API returned HTTP ${response.status}.`);
  const value = await response.json();
  cache.set(key, { value, expiresAt: Date.now() + 60_000 });
  return value;
}

function catalogActions(type) {
  if (type === "live") return { categories: "get_live_categories", items: "get_live_streams" };
  if (type === "movies") return { categories: "get_vod_categories", items: "get_vod_streams" };
  if (type === "series") return { categories: "get_series_categories", items: "get_series" };
  return null;
}

function safeLogoUrl(value, config) {
  if (!value) return null;
  try {
    const url = new URL(value);
    if (!["http:", "https:"].includes(url.protocol) || url.username || url.password) return null;
    if (url.href.includes(config.username) || url.href.includes(config.password)) return null;
    return url.href;
  } catch {
    return null;
  }
}

function normalizeCatalogItem(type, item, basePath, config) {
  const isSeries = type === "series";
  const id = String(isSeries ? item.series_id : item.stream_id);
  const extension = safeExtension(item.container_extension, type === "live" ? "m3u8" : "mp4")
    || (type === "live" ? "m3u8" : "mp4");
  return {
    stream_id: id,
    name: String(item.name || item.title || "بدون عنوان"),
    logo_url: safeLogoUrl(item.stream_icon || item.cover || item.cover_big, config),
    category_id: item.category_id == null ? null : String(item.category_id),
    category_name: item.category_name || "",
    content_type: type === "live" ? "live" : type === "movies" ? "movie" : "series",
    stream_type: type === "live" || extension === "m3u8" || extension === "ts" ? "hls" : "mp4",
    stream_url: isSeries
      ? ""
      : `${basePath}/api/play/${type === "live" ? "live" : "movie"}/${encodeURIComponent(id)}?ext=${extension}`
  };
}

function encryptTarget(url, config) {
  const iv = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", config.cipherKey, iv);
  const encrypted = Buffer.concat([cipher.update(url.href, "utf8"), cipher.final()]);
  const tag = cipher.getAuthTag();
  return Buffer.concat([iv, tag, encrypted]).toString("base64url");
}

function decryptTarget(token, config) {
  if (!/^[A-Za-z0-9_-]{40,4096}$/.test(token)) throw new Error("Invalid media token.");
  const data = Buffer.from(token, "base64url");
  if (data.length < 29) throw new Error("Invalid media token.");
  const decipher = createDecipheriv("aes-256-gcm", config.cipherKey, data.subarray(0, 12));
  decipher.setAuthTag(data.subarray(12, 28));
  const text = Buffer.concat([decipher.update(data.subarray(28)), decipher.final()]).toString("utf8");
  const url = new URL(text);
  if (!allowedMediaUrl(url, config)) throw new Error("Media URL is not allowed.");
  return url;
}

function routeForPlaylistUri(uri, playlistUrl, config) {
  const target = new URL(uri, playlistUrl);
  if (!allowedMediaUrl(target, config)) throw new Error("Playlist references a host outside MEDIA_ALLOWED_HOSTS.");
  return `/api/relay/${encryptTarget(target, config)}`;
}

function rewritePlaylist(text, playlistUrl, config) {
  return text.split(/\r?\n/).map((line) => {
    const trimmed = line.trim();
    if (!trimmed) return line;
    if (!trimmed.startsWith("#")) return routeForPlaylistUri(trimmed, playlistUrl, config);
    return line.replace(/URI="([^"]+)"/g, (_match, uri) =>
      `URI="${routeForPlaylistUri(uri, playlistUrl, config)}"`);
  }).join("\n");
}

function getViewerCounts() {
  const now = Date.now();
  const counts = Object.create(null);
  for (const [sessionId, session] of viewerSessions) {
    if (session.lastSeenAt <= now - 90_000) {
      viewerSessions.delete(sessionId);
      continue;
    }
    counts[session.channelId] = (counts[session.channelId] || 0) + 1;
  }
  return {
    total_viewers: Object.values(counts).reduce((total, count) => total + count, 0),
    channel_counts: counts
  };
}

async function readJsonBody(request) {
  const chunks = [];
  let length = 0;
  for await (const chunk of request) {
    length += chunk.length;
    if (length > 2048) throw new Error("Request body is too large.");
    chunks.push(chunk);
  }
  return JSON.parse(Buffer.concat(chunks).toString("utf8"));
}

function upstreamMediaUrl(config, type, id, extension) {
  const segment = (value) => encodeURIComponent(value);
  const folder = type === "live" ? "live" : type === "episode" ? "series" : "movie";
  const path = `${folder}/${segment(config.username)}/${segment(config.password)}/${segment(id)}.${extension}`;
  return new URL(path, config.baseUrl);
}

async function proxyMedia(request, response, config, target, downloadName = null) {
  const headers = { "User-Agent": "KickPlus/1.0" };
  if (request.headers.range) headers.Range = request.headers.range;
  const upstream = await fetchWithRedirects(target, { headers }, config);
  if (!upstream.ok && upstream.status !== 206) {
    upstream.body?.cancel();
    sendJson(response, 502, { error: "Provider could not serve this media item." });
    return;
  }

  const contentType = upstream.headers.get("content-type") || "application/octet-stream";
  const isPlaylist = target.pathname.toLowerCase().endsWith(".m3u8")
    || contentType.toLowerCase().includes("mpegurl");
  if (isPlaylist) {
    const text = await upstream.text();
    let rewritten;
    try {
      rewritten = rewritePlaylist(text, target, config);
    } catch (error) {
      console.error("Playlist rewrite failed; check MEDIA_ALLOWED_HOSTS.");
      sendJson(response, 502, { error: "Provider playlist contains an unsupported media host." });
      return;
    }
    response.writeHead(upstream.status, {
      "Content-Type": "application/vnd.apple.mpegurl",
      "Cache-Control": "no-store"
    });
    response.end(rewritten);
    return;
  }

  const responseHeaders = {
    "Content-Type": contentType,
    "Cache-Control": "no-store",
    "Accept-Ranges": upstream.headers.get("accept-ranges") || "bytes"
  };
  for (const header of ["content-length", "content-range"]) {
    const value = upstream.headers.get(header);
    if (value) responseHeaders[header] = value;
  }
  if (downloadName) {
    const safeName = downloadName.replace(/[^a-zA-Z0-9._-]/g, "_").slice(0, 100) || "media";
    responseHeaders["Content-Disposition"] = `attachment; filename="${safeName}"`;
  }
  response.writeHead(upstream.status, responseHeaders);
  if (!upstream.body || request.method === "HEAD") {
    response.end();
    return;
  }
  await pipeline(Readable.fromWeb(upstream.body), response);
}

async function handleRequest(request, response) {
  setCors(response);
  if (request.method === "OPTIONS") {
    response.writeHead(204);
    response.end();
    return;
  }
  if (!["GET", "HEAD", "POST"].includes(request.method)) {
    sendJson(response, 405, { error: "Method not allowed." });
    return;
  }

  const requestUrl = new URL(request.url, `http://${request.headers.host || "localhost"}`);
  if (requestUrl.pathname === "/health") {
    sendJson(response, 200, { ok: true, service: "kick-plus-provider-bridge" });
    return;
  }
  if (!checkRateLimit(request)) {
    sendJson(response, 429, { error: "Too many requests. Try again shortly." });
    return;
  }

  if (requestUrl.pathname === "/api/presence") {
    if (request.method !== "POST") {
      sendJson(response, 405, { error: "Use POST for presence actions." });
      return;
    }
    try {
      const payload = await readJsonBody(request);
      if (payload.action === "stats") {
        sendJson(response, 200, getViewerCounts());
        return;
      }
      if (!uuidPattern.test(String(payload.session_id || ""))) {
        sendJson(response, 400, { error: "Invalid session id." });
        return;
      }
      if (payload.action === "start") {
        if (!/^\d{1,20}$/.test(String(payload.channel_id || ""))) {
          sendJson(response, 400, { error: "Invalid live channel id." });
          return;
        }
        viewerSessions.set(payload.session_id, {
          channelId: String(payload.channel_id),
          lastSeenAt: Date.now()
        });
        sendJson(response, 200, getViewerCounts());
        return;
      }
      const session = viewerSessions.get(payload.session_id);
      if (payload.action === "heartbeat") {
        if (!session) {
          sendJson(response, 404, { error: "Viewer session not found." });
          return;
        }
        session.lastSeenAt = Date.now();
        sendJson(response, 200, { ok: true });
        return;
      }
      if (payload.action === "stop") {
        viewerSessions.delete(payload.session_id);
        sendJson(response, 200, getViewerCounts());
        return;
      }
      sendJson(response, 400, { error: "Unsupported presence action." });
    } catch (error) {
      sendJson(response, 400, { error: "Invalid presence request." });
    }
    return;
  }

  let config;
  try {
    config = providerConfig();
  } catch (error) {
    sendJson(response, 503, { error: "Provider bridge is not configured in Render." });
    return;
  }

  try {
    const basePath = "";
    if (requestUrl.pathname === "/api/catalog") {
      const type = requestUrl.searchParams.get("type") || "live";
      const actions = catalogActions(type);
      if (!actions) {
        sendJson(response, 400, { error: "type must be live, movies, or series." });
        return;
      }
      const [categories, items] = await Promise.all([
        providerJson(config, { action: actions.categories }),
        providerJson(config, { action: actions.items })
      ]);
      if (!Array.isArray(categories) || !Array.isArray(items)) {
        sendJson(response, 502, { error: "Provider returned an unexpected catalog format." });
        return;
      }
      const categoryId = requestUrl.searchParams.get("category_id");
      const search = (requestUrl.searchParams.get("search") || "").trim().toLocaleLowerCase();
      const filtered = items.filter((item) => {
        if (categoryId && String(item.category_id) !== categoryId) return false;
        return !search || String(item.name || item.title || "").toLocaleLowerCase().includes(search);
      });
      sendJson(response, 200, {
        categories: categories.map((item) => ({
          id: String(item.category_id),
          name: String(item.category_name || "بدون تصنيف"),
          slug: String(item.category_id),
          sort_order: Number(item.parent_id || 0)
        })),
        items: filtered.map((item) => normalizeCatalogItem(type, item, basePath, config))
      });
      return;
    }

    const seriesMatch = requestUrl.pathname.match(/^\/api\/series\/(\d{1,20})$/);
    if (seriesMatch) {
      const details = await providerJson(config, {
        action: "get_series_info",
        series_id: seriesMatch[1]
      });
      const episodes = Object.entries(details.episodes || {}).flatMap(([season, values]) =>
        (Array.isArray(values) ? values : []).map((episode) => {
          const id = String(episode.id || episode.stream_id || "");
          const extension = safeExtension(episode.container_extension);
          if (!extension) return null;
          return {
            stream_id: id,
            name: String(episode.title || episode.name || `الحلقة ${id}`),
            category_name: `الموسم ${season}`,
            content_type: "episode",
            stream_type: extension === "m3u8" || extension === "ts" ? "hls" : "mp4",
            stream_url: `/api/play/episode/${encodeURIComponent(id)}?ext=${extension}`
          };
        }).filter((episode) => episode && /^\d{1,20}$/.test(episode.stream_id))
      );
      sendJson(response, 200, {
        name: String(details.info?.name || "المسلسل"),
        episodes
      });
      return;
    }

    const mediaMatch = requestUrl.pathname.match(/^\/api\/play\/(live|movie|episode)\/(\d{1,20})$/);
    if (mediaMatch) {
      const [, type, id] = mediaMatch;
      const extension = safeExtension(requestUrl.searchParams.get("ext"), type === "live" ? "m3u8" : "mp4");
      if (!extension || !safeNumberId(id)) {
        sendJson(response, 400, { error: "Invalid media identifier or extension." });
        return;
      }
      const isDownload = requestUrl.searchParams.get("download") === "1";
      if (isDownload && (type === "live" || process.env.ALLOW_DOWNLOADS !== "true")) {
        sendJson(response, 403, { error: "Downloads are disabled for this service." });
        return;
      }
      const target = upstreamMediaUrl(config, type, id, extension);
      await proxyMedia(request, response, config, target, isDownload ? `${type}-${id}.${extension}` : null);
      return;
    }

    const relayMatch = requestUrl.pathname.match(/^\/api\/relay\/([A-Za-z0-9_-]+)$/);
    if (relayMatch) {
      const target = decryptTarget(relayMatch[1], config);
      await proxyMedia(request, response, config, target);
      return;
    }

    sendJson(response, 404, { error: "Not found." });
  } catch (error) {
    console.error("Provider request failed.");
    if (!response.headersSent) sendJson(response, 502, { error: "Provider request failed. Check provider settings and API availability." });
    else response.destroy(error);
  }
}

const server = createServer((request, response) => {
  void handleRequest(request, response);
});
server.listen(port, "0.0.0.0", () => {
  console.log(`Kick Plus provider bridge listening on port ${port}.`);
});
