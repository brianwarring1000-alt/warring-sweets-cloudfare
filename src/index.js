const VALID_CATEGORIES = new Set(["sweets", "decor", "setups"]);
const ALLOWED_TYPES = new Map([
  ["image/jpeg", "jpg"],
  ["image/png", "png"],
  ["image/webp", "webp"],
  ["image/gif", "gif"],
]);
const MAX_UPLOAD_BYTES = 10 * 1024 * 1024; // 10 MB
const GALLERY_INDEX_KEY = "meta/gallery.json";
const INQUIRIES_INDEX_KEY = "meta/inquiries.json";
const TOKEN_TTL_MS = 7 * 24 * 60 * 60 * 1000; // 7 days

function jsonResponse(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      ...extraHeaders,
    },
  });
}

function logEvent(level, event, details = {}) {
  console.log(JSON.stringify({ level, event, ts: new Date().toISOString(), ...details }));
}

async function sha256Bytes(text) {
  const data = new TextEncoder().encode(String(text || ""));
  return new Uint8Array(await crypto.subtle.digest("SHA-256", data));
}

async function safeEqual(a, b) {
  const [hashA, hashB] = await Promise.all([sha256Bytes(a), sha256Bytes(b)]);
  return crypto.subtle.timingSafeEqual(hashA, hashB);
}

async function signSessionToken(secret, expiresAt) {
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const payload = String(expiresAt);
  const sig = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(payload));
  const sigHex = [...new Uint8Array(sig)].map((b) => b.toString(16).padStart(2, "0")).join("");
  return `${payload}.${sigHex}`;
}

async function verifySessionToken(token, secret) {
  if (!token || !secret || !token.includes(".")) return false;
  const [expiresStr, providedHex] = token.split(".");
  const expiresAt = Number(expiresStr);
  if (!Number.isFinite(expiresAt) || expiresAt < Date.now()) return false;
  const expected = await signSessionToken(secret, expiresAt);
  return safeEqual(token, expected);
}

async function requireAdmin(request, env) {
  if (!env.ADMIN_PASSWORD) {
    return jsonResponse(
      { error: "ADMIN_PASSWORD secret is not configured yet in Cloudflare Workers." },
      503
    );
  }
  const auth = request.headers.get("Authorization") || "";
  const token = auth.startsWith("Bearer ") ? auth.slice(7).trim() : "";
  const ok = await verifySessionToken(token, env.ADMIN_PASSWORD);
  if (!ok) {
    return jsonResponse({ error: "Unauthorized. Please sign in again." }, 401);
  }
  return null;
}

async function readJsonFromR2(bucket, key, fallback) {
  if (!bucket) return fallback;
  const obj = await bucket.get(key);
  if (!obj) return fallback;
  try {
    return await obj.json();
  } catch {
    return fallback;
  }
}

async function writeJsonToR2(bucket, key, value) {
  await bucket.put(key, JSON.stringify(value, null, 2), {
    httpMetadata: { contentType: "application/json; charset=utf-8" },
  });
}

function escapeHtml(str) {
  return String(str || "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

async function handleGetGallery(env) {
  if (!env.GALLERY_BUCKET) {
    return jsonResponse({ items: [], bucketConfigured: false });
  }
  const data = await readJsonFromR2(env.GALLERY_BUCKET, GALLERY_INDEX_KEY, { items: [] });
  return jsonResponse({ items: Array.isArray(data.items) ? data.items : [], bucketConfigured: true });
}

async function handleGetMedia(key, env) {
  if (!env.GALLERY_BUCKET || !key || !key.startsWith("uploads/")) {
    return new Response("Not Found", { status: 404 });
  }
  const object = await env.GALLERY_BUCKET.get(key);
  if (!object) {
    return new Response("Not Found", { status: 404 });
  }
  const headers = new Headers();
  object.writeHttpMetadata(headers);
  headers.set("etag", object.httpEtag);
  headers.set("Cache-Control", "public, max-age=31536000, immutable");
  return new Response(object.body, { headers });
}

async function handleAdminLogin(request, env) {
  if (!env.ADMIN_PASSWORD) {
    return jsonResponse(
      { error: "ADMIN_PASSWORD secret is not set in Cloudflare Workers yet." },
      503
    );
  }
  let body;
  try {
    body = await request.json();
  } catch {
    return jsonResponse({ error: "Invalid JSON payload." }, 400);
  }
  const password = String(body?.password || "");
  const valid = await safeEqual(password, env.ADMIN_PASSWORD);
  if (!valid) {
    logEvent("warn", "admin_login_failed");
    return jsonResponse({ error: "Incorrect password." }, 401);
  }
  const expiresAt = Date.now() + TOKEN_TTL_MS;
  const token = await signSessionToken(env.ADMIN_PASSWORD, expiresAt);
  logEvent("info", "admin_login_success");
  return jsonResponse({ ok: true, token, expiresAt });
}

async function handleAdminUpload(request, env) {
  const authError = await requireAdmin(request, env);
  if (authError) return authError;
  if (!env.GALLERY_BUCKET) {
    return jsonResponse({ error: "R2 GALLERY_BUCKET binding is not configured." }, 503);
  }

  const formData = await request.formData();
  const file = formData.get("file");
  const category = String(formData.get("category") || "").trim().toLowerCase();
  const title = String(formData.get("title") || "").trim();
  const badge = String(formData.get("badge") || "").trim();
  const description = String(formData.get("description") || "").trim();

  if (!VALID_CATEGORIES.has(category)) {
    return jsonResponse({ error: "Invalid category. Choose sweets, decor, or setups." }, 400);
  }
  if (!file || typeof file === "string") {
    return jsonResponse({ error: "Please attach an image file." }, 400);
  }
  const ext = ALLOWED_TYPES.get(file.type);
  if (!ext) {
    return jsonResponse({ error: "Unsupported file type. Use JPG, PNG, WebP, or GIF." }, 400);
  }
  if (file.size > MAX_UPLOAD_BYTES) {
    return jsonResponse({ error: "Image is too large (max 10 MB)." }, 413);
  }

  const id = crypto.randomUUID();
  const key = `uploads/${category}/${id}.${ext}`;
  await env.GALLERY_BUCKET.put(key, file.stream(), {
    httpMetadata: { contentType: file.type },
  });

  const defaultLabels = {
    sweets: { title: "Custom Homemade Sweet", badge: "Custom Sweet" },
    decor: { title: "Custom Party Decor", badge: "Party Decor" },
    setups: { title: "Complete Celebration Setup", badge: "Full Setup" },
  };

  const newItem = {
    id,
    category,
    title: title || defaultLabels[category].title,
    badge: badge || defaultLabels[category].badge,
    description: description || "Handcrafted by Warring Sweets and Party Decor.",
    imageUrl: `/media/${key}`,
    key,
    createdAt: new Date().toISOString(),
  };

  const data = await readJsonFromR2(env.GALLERY_BUCKET, GALLERY_INDEX_KEY, { items: [] });
  const items = Array.isArray(data.items) ? data.items : [];
  items.unshift(newItem);
  await writeJsonToR2(env.GALLERY_BUCKET, GALLERY_INDEX_KEY, { items });

  logEvent("info", "gallery_photo_uploaded", { id, category, size: file.size });
  return jsonResponse({ ok: true, item: newItem }, 201);
}

async function handleAdminReorder(request, env) {
  const authError = await requireAdmin(request, env);
  if (authError) return authError;
  if (!env.GALLERY_BUCKET) {
    return jsonResponse({ error: "R2 GALLERY_BUCKET binding is not configured." }, 503);
  }

  let body;
  try {
    body = await request.json();
  } catch {
    return jsonResponse({ error: "Invalid JSON payload." }, 400);
  }
  const category = String(body?.category || "").trim().toLowerCase();
  const orderedIds = Array.isArray(body?.orderedIds) ? body.orderedIds : [];
  if (!VALID_CATEGORIES.has(category)) {
    return jsonResponse({ error: "Invalid category." }, 400);
  }

  const data = await readJsonFromR2(env.GALLERY_BUCKET, GALLERY_INDEX_KEY, { items: [] });
  const items = Array.isArray(data.items) ? data.items : [];
  const catItems = items.filter((item) => item.category === category);
  const otherItems = items.filter((item) => item.category !== category);

  const byId = new Map(catItems.map((item) => [item.id, item]));
  const reordered = [];
  for (const id of orderedIds) {
    if (byId.has(id)) {
      reordered.push(byId.get(id));
      byId.delete(id);
    }
  }
  for (const remaining of byId.values()) {
    reordered.push(remaining);
  }

  await writeJsonToR2(env.GALLERY_BUCKET, GALLERY_INDEX_KEY, {
    items: [...reordered, ...otherItems],
  });
  logEvent("info", "gallery_reordered", { category, count: reordered.length });
  return jsonResponse({ ok: true });
}

async function handleAdminDeleteItem(id, request, env) {
  const authError = await requireAdmin(request, env);
  if (authError) return authError;
  if (!env.GALLERY_BUCKET) {
    return jsonResponse({ error: "R2 GALLERY_BUCKET binding is not configured." }, 503);
  }

  const data = await readJsonFromR2(env.GALLERY_BUCKET, GALLERY_INDEX_KEY, { items: [] });
  const items = Array.isArray(data.items) ? data.items : [];
  const target = items.find((item) => item.id === id);
  if (!target) {
    return jsonResponse({ error: "Photo not found." }, 404);
  }

  if (target.key) {
    await env.GALLERY_BUCKET.delete(target.key);
  }
  const remaining = items.filter((item) => item.id !== id);
  await writeJsonToR2(env.GALLERY_BUCKET, GALLERY_INDEX_KEY, { items: remaining });
  logEvent("info", "gallery_photo_deleted", { id, category: target.category });
  return jsonResponse({ ok: true });
}

async function handleAdminGetInquiries(request, env) {
  const authError = await requireAdmin(request, env);
  if (authError) return authError;
  if (!env.GALLERY_BUCKET) {
    return jsonResponse({ inquiries: [] });
  }
  const data = await readJsonFromR2(env.GALLERY_BUCKET, INQUIRIES_INDEX_KEY, { inquiries: [] });
  return jsonResponse({ inquiries: Array.isArray(data.inquiries) ? data.inquiries : [] });
}

async function handleAdminDeleteInquiry(id, request, env) {
  const authError = await requireAdmin(request, env);
  if (authError) return authError;
  if (!env.GALLERY_BUCKET) {
    return jsonResponse({ ok: true });
  }
  const data = await readJsonFromR2(env.GALLERY_BUCKET, INQUIRIES_INDEX_KEY, { inquiries: [] });
  const remaining = (data.inquiries || []).filter((inq) => inq.id !== id);
  await writeJsonToR2(env.GALLERY_BUCKET, INQUIRIES_INDEX_KEY, { inquiries: remaining });
  return jsonResponse({ ok: true });
}

async function handleInquiry(request, env) {
  let body;
  try {
    body = await request.json();
  } catch {
    return jsonResponse({ error: "Invalid request body." }, 400);
  }

  if (body?._honey) {
    return jsonResponse({ ok: true, emailed: true, saved: false });
  }

  const name = String(body?.name || "").trim();
  const email = String(body?.email || "").trim();
  const phone = String(body?.phone || "").trim() || "Not provided";
  const eventDate = String(body?.eventDate || "").trim();
  const guestCount = String(body?.guestCount || "").trim() || "Not specified";
  const selectedPackage = String(body?.selectedPackage || "").trim() || "Custom Quote";
  const details = String(body?.details || "").trim();

  if (!name || !email || !eventDate || !details) {
    return jsonResponse(
      { error: "Please fill out your name, email address, event date, and event details." },
      400
    );
  }

  const inquiry = {
    id: crypto.randomUUID(),
    name,
    email,
    phone,
    eventDate,
    guestCount,
    selectedPackage,
    details,
    createdAt: new Date().toISOString(),
  };

  // 1. Always save a backup copy to R2 (visible in /admin -> Inquiries)
  let saved = false;
  if (env.GALLERY_BUCKET) {
    try {
      const data = await readJsonFromR2(env.GALLERY_BUCKET, INQUIRIES_INDEX_KEY, { inquiries: [] });
      const inquiries = Array.isArray(data.inquiries) ? data.inquiries : [];
      inquiries.unshift(inquiry);
      await writeJsonToR2(env.GALLERY_BUCKET, INQUIRIES_INDEX_KEY, {
        inquiries: inquiries.slice(0, 200),
      });
      saved = true;
    } catch (err) {
      logEvent("error", "inquiry_r2_save_failed", { error: String(err) });
    }
  }

  // 2. Send email directly via Resend if RESEND_API_KEY is configured
  let emailed = false;
  const businessEmail = env.BUSINESS_EMAIL || "warringsweetsandpartydecor@gmail.com";
  const fromEmail = env.FROM_EMAIL || "Warring Sweets <onboarding@resend.dev>";

  if (env.RESEND_API_KEY) {
    try {
      const html = `
        <div style="font-family: Georgia, serif; color: #5C4033; max-width: 600px; margin: 0 auto; background: #FDF6EC; padding: 24px; border: 3px solid #99D1A3; border-radius: 16px;">
          <h2 style="color: #9E00BA; margin-top: 0;">New Event Inquiry — Warring Sweets &amp; Party Decor</h2>
          <table style="width: 100%; border-collapse: collapse; background: #ffffff; border-radius: 10px; overflow: hidden;">
            <tr><td style="padding: 10px 14px; font-weight: bold; border-bottom: 1px solid #F2E4CE;">Name</td><td style="padding: 10px 14px; border-bottom: 1px solid #F2E4CE;">${escapeHtml(name)}</td></tr>
            <tr><td style="padding: 10px 14px; font-weight: bold; border-bottom: 1px solid #F2E4CE;">Email</td><td style="padding: 10px 14px; border-bottom: 1px solid #F2E4CE;"><a href="mailto:${escapeHtml(email)}">${escapeHtml(email)}</a></td></tr>
            <tr><td style="padding: 10px 14px; font-weight: bold; border-bottom: 1px solid #F2E4CE;">Phone</td><td style="padding: 10px 14px; border-bottom: 1px solid #F2E4CE;">${escapeHtml(phone)}</td></tr>
            <tr><td style="padding: 10px 14px; font-weight: bold; border-bottom: 1px solid #F2E4CE;">Event Date</td><td style="padding: 10px 14px; border-bottom: 1px solid #F2E4CE;">${escapeHtml(eventDate)}</td></tr>
            <tr><td style="padding: 10px 14px; font-weight: bold; border-bottom: 1px solid #F2E4CE;">Guest Count</td><td style="padding: 10px 14px; border-bottom: 1px solid #F2E4CE;">${escapeHtml(guestCount)}</td></tr>
            <tr><td style="padding: 10px 14px; font-weight: bold; border-bottom: 1px solid #F2E4CE;">Package</td><td style="padding: 10px 14px; border-bottom: 1px solid #F2E4CE;">${escapeHtml(selectedPackage)}</td></tr>
            <tr><td style="padding: 10px 14px; font-weight: bold; vertical-align: top;">Details</td><td style="padding: 10px 14px; white-space: pre-wrap;">${escapeHtml(details)}</td></tr>
          </table>
          <p style="font-size: 13px; color: #7A5A4A; margin-top: 16px;">Hit <strong>Reply</strong> in Gmail to respond directly to ${escapeHtml(name)}.</p>
        </div>
      `;

      const res = await fetch("https://api.resend.com/emails", {
        method: "POST",
        headers: {
          Authorization: `Bearer ${env.RESEND_API_KEY}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          from: fromEmail,
          to: [businessEmail],
          reply_to: email,
          subject: `New Inquiry from ${name} — ${selectedPackage} (${eventDate})`,
          html,
        }),
      });
      if (!res.ok) {
        const errText = await res.text();
        logEvent("error", "resend_email_failed", { status: res.status, body: errText.slice(0, 200) });
      } else {
        emailed = true;
      }
    } catch (err) {
      logEvent("error", "resend_email_exception", { error: String(err) });
    }
  }

  logEvent("info", "inquiry_received", { id: inquiry.id, saved, emailed, selectedPackage });
  return jsonResponse({ ok: true, id: inquiry.id, saved, emailed });
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const { pathname } = url;

    try {
      if (pathname === "/api/gallery" && request.method === "GET") {
        return await handleGetGallery(env);
      }

      if (pathname.startsWith("/media/") && request.method === "GET") {
        const key = decodeURIComponent(pathname.slice("/media/".length));
        return await handleGetMedia(key, env);
      }

      if (pathname === "/api/inquiry" && request.method === "POST") {
        return await handleInquiry(request, env);
      }

      if (pathname === "/api/admin/login" && request.method === "POST") {
        return await handleAdminLogin(request, env);
      }

      if (pathname === "/api/admin/upload" && request.method === "POST") {
        return await handleAdminUpload(request, env);
      }

      if (pathname === "/api/admin/reorder" && request.method === "POST") {
        return await handleAdminReorder(request, env);
      }

      if (pathname.startsWith("/api/admin/item/") && request.method === "DELETE") {
        const id = decodeURIComponent(pathname.slice("/api/admin/item/".length));
        return await handleAdminDeleteItem(id, request, env);
      }

      if (pathname === "/api/admin/inquiries" && request.method === "GET") {
        return await handleAdminGetInquiries(request, env);
      }

      if (pathname.startsWith("/api/admin/inquiries/") && request.method === "DELETE") {
        const id = decodeURIComponent(pathname.slice("/api/admin/inquiries/".length));
        return await handleAdminDeleteInquiry(id, request, env);
      }

      // Fall through to static assets (public/index.html, public/admin/index.html, public/images/*)
      return env.ASSETS.fetch(request);
    } catch (err) {
      logEvent("error", "unhandled_worker_error", { pathname, error: String(err) });
      return jsonResponse({ error: "Internal server error." }, 500);
    }
  },
};
