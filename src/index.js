const ORDER_ID_REGEX = /^S-P-\d{7}-SP-ORDER$/;
const TELEGRAM_MAX_LENGTH = 4000;
const RATE_LIMIT_WINDOW_MS = 60_000;
const RATE_LIMIT_MAX_REQUESTS = 15;

const ipRequestTracker = new Map();
let cachedGoogleToken = {
  accessToken: null,
  expiresAt: 0
};

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const allowedOrigins = parseAllowedOrigins(env.ALLOWED_ORIGINS);
    const requestOrigin = request.headers.get("Origin") || "";
    const corsOrigin = getCorsOrigin(requestOrigin, allowedOrigins);

    if (request.method === "OPTIONS") {
      if (!corsOrigin) {
        return jsonResponse({ success: false, error: "Origin not allowed." }, 403);
      }
      return new Response(null, {
        status: 204,
        headers: buildCorsHeaders(corsOrigin)
      });
    }

    if (url.pathname !== "/api/order-notification") {
      return jsonResponse({ success: false, error: "Not found." }, 404, corsOrigin);
    }

    if (request.method !== "POST") {
      return jsonResponse({ success: false, error: "Method not allowed." }, 405, corsOrigin);
    }

    // ১. Origin + Secret Header যৌথ যাচাই (শুধু Origin-এর ওপর নির্ভর নয়)
    if (!isOriginAuthorized(request, allowedOrigins)) {
      return jsonResponse({ success: false, error: "Forbidden origin." }, 403, corsOrigin);
    }

    const clientToken = request.headers.get("X-Checkout-Token") || "";
    if (!env.CLIENT_REQUEST_SECRET || !timingSafeEqual(clientToken, env.CLIENT_REQUEST_SECRET)) {
      return jsonResponse({ success: false, error: "Unauthorized request." }, 401, corsOrigin);
    }

    // ২. Rate Limiting (Cloudflare Binding থাকলে সেটি, নাহলে ইন-আইসোলেট fallback)
    const clientIp = request.headers.get("CF-Connecting-IP") || "unknown";
    const rateLimitAllowed = await checkRateLimit(env, clientIp);
    if (!rateLimitAllowed) {
      return jsonResponse(
        { success: false, error: "Too many requests. Please try again later." },
        429,
        corsOrigin
      );
    }

    // ৩. Request Body Validation
    let body;
    try {
      body = await request.json();
    } catch {
      return jsonResponse({ success: false, error: "Invalid JSON payload." }, 400, corsOrigin);
    }

    const orderId = typeof body?.orderId === "string" ? body.orderId.trim() : "";
    if (!ORDER_ID_REGEX.test(orderId)) {
      return jsonResponse({ success: false, error: "Invalid orderId format." }, 400, corsOrigin);
    }

    // ৪. Worker Secrets যাচাই
    const projectId = env.FIREBASE_PROJECT_ID || "sera-product";
    if (!env.FIREBASE_CLIENT_EMAIL || !env.FIREBASE_PRIVATE_KEY) {
      console.error("Missing Firebase Service Account secrets.");
      return jsonResponse({ success: false, error: "Server configuration error." }, 500, corsOrigin);
    }

    try {
      const accessToken = await getGoogleAccessToken(
        env.FIREBASE_CLIENT_EMAIL,
        env.FIREBASE_PRIVATE_KEY
      );

      // ৫. Firestore থেকে Order ও Telegram Config পড়া (লক নেওয়ার আগে যাচাই)
      const [orderResult, telegramConfigResult] = await Promise.all([
        fetchFirestoreDoc(projectId, accessToken, `orders/${encodeURIComponent(orderId)}`),
        fetchFirestoreDoc(projectId, accessToken, "telegrams/notification")
      ]);

      if (!orderResult.exists) {
        return jsonResponse({ success: false, error: "Order not found." }, 404, corsOrigin);
      }

      const orderData = parseFirestoreFields(orderResult.doc.fields);
      const orderValidationError = validateOrderData(orderData, orderId);
      if (orderValidationError) {
        return jsonResponse({ success: false, error: orderValidationError }, 422, corsOrigin);
      }

      if (!telegramConfigResult.exists) {
        console.error("telegrams/notification document does not exist.");
        return jsonResponse(
          { success: false, error: "Telegram configuration not found." },
          500,
          corsOrigin
        );
      }

      const telegramConfig = parseFirestoreFields(telegramConfigResult.doc.fields);
      const botToken =
        typeof telegramConfig.TELEGRAM_BOT_TOKEN === "string"
          ? telegramConfig.TELEGRAM_BOT_TOKEN.trim()
          : "";
      const rawChatId = telegramConfig.TELEGRAM_CHAT_ID;
      const chatIdNumber = Number(rawChatId);

      if (!botToken || typeof rawChatId !== "number" || !Number.isFinite(chatIdNumber) || chatIdNumber === 0) {
        console.error("Invalid Telegram configuration fields.");
        return jsonResponse(
          { success: false, error: "Invalid Telegram configuration." },
          500,
          corsOrigin
        );
      }

      const chatId = String(Math.trunc(chatIdNumber));

      // ৬. Firestore Transaction দিয়ে Atomic Notification Claim
      const claimResult = await claimNotificationLock(projectId, accessToken, orderId);

      if (claimResult.status === "ALREADY_SENT") {
        return jsonResponse(
          { success: true, duplicate: true, message: "Notification already sent." },
          200,
          corsOrigin
        );
      }

      if (claimResult.status === "IN_PROGRESS") {
        return jsonResponse(
          { success: false, duplicate: false, inProgress: true, message: "Notification is currently being processed." },
          409,
          corsOrigin
        );
      }

      if (claimResult.status === "RACE_LOST") {
        return jsonResponse(
          { success: true, duplicate: true, message: "Notification already claimed." },
          200,
          corsOrigin
        );
      }

      // ৭. Transaction-এর বাইরে Telegram API Call
      const messages = formatOrderTelegramMessages(orderData);

      try {
        const lastMessageId = await sendTelegramMessages(botToken, chatId, messages);

        await updateNotificationLog(projectId, accessToken, orderId, {
          status: "sent",
          sentAt: new Date().toISOString(),
          updatedAt: new Date().toISOString(),
          telegramMessageId: lastMessageId,
          lastError: ""
        });

        return jsonResponse(
          { success: true, duplicate: false, message: "Notification sent successfully." },
          200,
          corsOrigin
        );
      } catch (telegramError) {
        const errMsg = String(telegramError?.message || telegramError).slice(0, 500);
        console.error("Telegram API send error:", { orderId, error: errMsg });

        await updateNotificationLog(projectId, accessToken, orderId, {
          status: "failed",
          updatedAt: new Date().toISOString(),
          lastError: errMsg
        }).catch(logErr => {
          console.error("Failed to update notification log to failed:", logErr);
        });

        return jsonResponse(
          { success: false, error: "Failed to send Telegram notification." },
          502,
          corsOrigin
        );
      }
    } catch (error) {
      console.error("Worker unhandled error:", error);
      return jsonResponse({ success: false, error: "Internal server error." }, 500, corsOrigin);
    }
  }
};

// ==========================================
// AUTH, ORIGIN & RATE LIMIT HELPERS
// ==========================================
function parseAllowedOrigins(rawOrigins) {
  if (!rawOrigins) return [];
  return rawOrigins
    .split(",")
    .map(origin => origin.trim())
    .filter(Boolean);
}

function getCorsOrigin(requestOrigin, allowedOrigins) {
  if (!requestOrigin) return "";
  if (allowedOrigins.includes(requestOrigin)) return requestOrigin;
  return "";
}

function isOriginAuthorized(request, allowedOrigins) {
  if (allowedOrigins.length === 0) return false;
  const origin = request.headers.get("Origin");
  if (origin && allowedOrigins.includes(origin)) return true;

  const referer = request.headers.get("Referer");
  if (referer) {
    try {
      const refererOrigin = new URL(referer).origin;
      if (allowedOrigins.includes(refererOrigin)) return true;
    } catch {
      return false;
    }
  }
  return false;
}

function buildCorsHeaders(corsOrigin) {
  const headers = {
    "Access-Control-Allow-Methods": "POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, X-Checkout-Token",
    "Access-Control-Max-Age": "86400",
    Vary: "Origin"
  };
  if (corsOrigin) {
    headers["Access-Control-Allow-Origin"] = corsOrigin;
  }
  return headers;
}

function timingSafeEqual(a, b) {
  const encoder = new TextEncoder();
  const aBytes = encoder.encode(a);
  const bBytes = encoder.encode(b);
  if (aBytes.length !== bBytes.length) return false;
  let diff = 0;
  for (let i = 0; i < aBytes.length; i++) {
    diff |= aBytes[i] ^ bBytes[i];
  }
  return diff === 0;
}

async function checkRateLimit(env, key) {
  if (env.RATE_LIMITER && typeof env.RATE_LIMITER.limit === "function") {
    const { success } = await env.RATE_LIMITER.limit({ key });
    return success;
  }

  const now = Date.now();
  const entry = ipRequestTracker.get(key);
  if (!entry || now - entry.windowStart > RATE_LIMIT_WINDOW_MS) {
    ipRequestTracker.set(key, { windowStart: now, count: 1 });
    return true;
  }

  if (entry.count >= RATE_LIMIT_MAX_REQUESTS) {
    return false;
  }

  entry.count += 1;
  return true;
}

function jsonResponse(payload, status = 200, corsOrigin = "") {
  const headers = {
    "Content-Type": "application/json; charset=utf-8",
    ...buildCorsHeaders(corsOrigin)
  };
  return new Response(JSON.stringify(payload), { status, headers });
}

// ==========================================
// GOOGLE SERVICE ACCOUNT OAUTH2 (WEB CRYPTO)
// ==========================================
async function getGoogleAccessToken(clientEmail, rawPrivateKey) {
  const nowSec = Math.floor(Date.now() / 1000);
  if (cachedGoogleToken.accessToken && cachedGoogleToken.expiresAt - 60 > nowSec) {
    return cachedGoogleToken.accessToken;
  }

  const privateKeyPem = rawPrivateKey.replace(/\\n/g, "\n");
  const keyBuffer = pemToArrayBuffer(privateKeyPem);

  const cryptoKey = await crypto.subtle.importKey(
    "pkcs8",
    keyBuffer,
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
    false,
    ["sign"]
  );

  const header = base64UrlEncode(JSON.stringify({ alg: "RS256", typ: "JWT" }));
  const claimSet = base64UrlEncode(
    JSON.stringify({
      iss: clientEmail,
      scope: "https://www.googleapis.com/auth/datastore",
      aud: "https://oauth2.googleapis.com/token",
      iat: nowSec,
      exp: nowSec + 3600
    })
  );

  const unsignedJwt = `${header}.${claimSet}`;
  const signature = await crypto.subtle.sign(
    "RSASSA-PKCS1-v1_5",
    cryptoKey,
    new TextEncoder().encode(unsignedJwt)
  );

  const jwt = `${unsignedJwt}.${base64UrlEncodeBytes(new Uint8Array(signature))}`;

  const tokenRes = await fetch("https://oauth2.googleapis.com/token", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
      assertion: jwt
    })
  });

  if (!tokenRes.ok) {
    const errText = await tokenRes.text();
    throw new Error(`Google OAuth token error (${tokenRes.status}): ${errText}`);
  }

  const tokenData = await tokenRes.json();
  cachedGoogleToken = {
    accessToken: tokenData.access_token,
    expiresAt: nowSec + (Number(tokenData.expires_in) || 3600)
  };

  return cachedGoogleToken.accessToken;
}

function pemToArrayBuffer(pem) {
  const base64 = pem
    .replace(/-----BEGIN PRIVATE KEY-----/g, "")
    .replace(/-----END PRIVATE KEY-----/g, "")
    .replace(/\s+/g, "");
  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes.buffer;
}

function base64UrlEncode(str) {
  return base64UrlEncodeBytes(new TextEncoder().encode(str));
}

function base64UrlEncodeBytes(bytes) {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

// ==========================================
// FIRESTORE REST API HELPERS
// ==========================================
function firestoreBaseUrl(projectId) {
  return `https://firestore.googleapis.com/v1/projects/${projectId}/databases/(default)/documents`;
}

async function fetchFirestoreDoc(projectId, accessToken, docPath, transactionToken = null) {
  const url = new URL(`${firestoreBaseUrl(projectId)}/${docPath}`);
  if (transactionToken) {
    url.searchParams.set("transaction", transactionToken);
  }

  const res = await fetch(url.toString(), {
    headers: { Authorization: `Bearer ${accessToken}` }
  });

  if (res.status === 404) {
    return { exists: false, doc: null };
  }

  if (!res.ok) {
    const errText = await res.text();
    throw new Error(`Firestore GET ${docPath} failed (${res.status}): ${errText}`);
  }

  const doc = await res.json();
  return { exists: true, doc };
}

async function claimNotificationLock(projectId, accessToken, orderId) {
  const baseUrl = firestoreBaseUrl(projectId);

  const beginRes = await fetch(`${baseUrl}:beginTransaction`, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${accessToken}`,
      "Content-Type": "application/json"
    },
    body: JSON.stringify({ options: { readWrite: {} } })
  });

  if (!beginRes.ok) {
    const errText = await beginRes.text();
    throw new Error(`beginTransaction failed (${beginRes.status}): ${errText}`);
  }

  const { transaction: txToken } = await beginRes.json();
  const logDocPath = `telegramNotificationLogs/${encodeURIComponent(orderId)}`;
  const fullDocName = `projects/${projectId}/databases/(default)/documents/telegramNotificationLogs/${orderId}`;

  const existing = await fetchFirestoreDoc(projectId, accessToken, logDocPath, txToken);

  let attempts = 1;
  let createdAt = new Date().toISOString();
  let precondition = { exists: false };

  if (existing.exists) {
    const data = parseFirestoreFields(existing.doc.fields);

    if (data.status === "sent") {
      await rollbackTransaction(baseUrl, accessToken, txToken);
      return { status: "ALREADY_SENT" };
    }

    if (data.status === "processing") {
      await rollbackTransaction(baseUrl, accessToken, txToken);
      return { status: "IN_PROGRESS" };
    }

    // শুধুমাত্র status === "failed" হলে পুনরায় Retry-এর জন্য Claim অনুমোদিত
    attempts = (Number(data.attempts) || 0) + 1;
    createdAt = typeof data.createdAt === "string" ? data.createdAt : createdAt;
    precondition = { updateTime: existing.doc.updateTime };
  }

  const nowIso = new Date().toISOString();
  const commitRes = await fetch(`${baseUrl}:commit`, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${accessToken}`,
      "Content-Type": "application/json"
    },
    body: JSON.stringify({
      transaction: txToken,
      writes: [
        {
          update: {
            name: fullDocName,
            fields: toFirestoreFields({
              orderId,
              status: "processing",
              attempts,
              createdAt,
              claimedAt: nowIso,
              updatedAt: nowIso,
              lastError: ""
            })
          },
          currentDocument: precondition
        }
      ]
    })
  });

  if (commitRes.status === 409 || commitRes.status === 412) {
    return { status: "RACE_LOST" };
  }

  if (!commitRes.ok) {
    const errText = await commitRes.text();
    throw new Error(`Transaction commit failed (${commitRes.status}): ${errText}`);
  }

  return { status: "CLAIMED", attempts };
}

async function rollbackTransaction(baseUrl, accessToken, txToken) {
  await fetch(`${baseUrl}:rollback`, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${accessToken}`,
      "Content-Type": "application/json"
    },
    body: JSON.stringify({ transaction: txToken })
  }).catch(() => {});
}

async function updateNotificationLog(projectId, accessToken, orderId, fieldsToUpdate) {
  const baseUrl = firestoreBaseUrl(projectId);
  const url = new URL(`${baseUrl}/telegramNotificationLogs/${encodeURIComponent(orderId)}`);
  for (const key of Object.keys(fieldsToUpdate)) {
    url.searchParams.append("updateMask.fieldPaths", key);
  }

  const res = await fetch(url.toString(), {
    method: "PATCH",
    headers: {
      Authorization: `Bearer ${accessToken}`,
      "Content-Type": "application/json"
    },
    body: JSON.stringify({
      fields: toFirestoreFields(fieldsToUpdate)
    })
  });

  if (!res.ok) {
    const errText = await res.text();
    throw new Error(`PATCH notification log failed (${res.status}): ${errText}`);
  }
}

function parseFirestoreFields(fields = {}) {
  const output = {};
  for (const [key, val] of Object.entries(fields)) {
    output[key] = parseFirestoreValue(val);
  }
  return output;
}

function parseFirestoreValue(val) {
  if (!val || typeof val !== "object") return null;
  if ("stringValue" in val) return val.stringValue;
  if ("integerValue" in val) return Number(val.integerValue);
  if ("doubleValue" in val) return Number(val.doubleValue);
  if ("booleanValue" in val) return Boolean(val.booleanValue);
  if ("timestampValue" in val) return val.timestampValue;
  if ("nullValue" in val) return null;
  if ("arrayValue" in val) {
    const values = val.arrayValue?.values || [];
    return values.map(parseFirestoreValue);
  }
  if ("mapValue" in val) {
    return parseFirestoreFields(val.mapValue?.fields || {});
  }
  return null;
}

function toFirestoreFields(obj) {
  const fields = {};
  for (const [key, val] of Object.entries(obj)) {
    fields[key] = toFirestoreValue(val);
  }
  return fields;
}

function toFirestoreValue(val) {
  if (val === null || val === undefined) return { nullValue: null };
  if (typeof val === "string") return { stringValue: val };
  if (typeof val === "boolean") return { booleanValue: val };
  if (typeof val === "number") {
    return Number.isInteger(val) ? { integerValue: String(val) } : { doubleValue: val };
  }
  if (Array.isArray(val)) {
    return { arrayValue: { values: val.map(toFirestoreValue) } };
  }
  if (typeof val === "object") {
    return { mapValue: { fields: toFirestoreFields(val) } };
  }
  return { stringValue: String(val) };
}

// ==========================================
// ORDER VALIDATION & TELEGRAM FORMATTING
// ==========================================
function validateOrderData(order, expectedOrderId) {
  if (!order || typeof order !== "object") return "Invalid order document.";
  if (order.orderId && order.orderId !== expectedOrderId) return "Order ID mismatch.";
  if (!order.name || typeof order.name !== "string") return "Missing customer name.";
  if (!order.phone || typeof order.phone !== "string") return "Missing customer phone.";
  if (!Array.isArray(order.productItem) || order.productItem.length === 0) {
    return "Order has no products.";
  }
  if (typeof order.total !== "number" || !Number.isFinite(order.total)) {
    return "Invalid order total.";
  }
  return null;
}

function escapeTelegramHTML(value) {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function formatDeliverySiteLabel(site) {
  if (site === "inside_dhaka") return "Inside Dhaka";
  if (site === "outside_dhaka") return "Outside Dhaka";
  return escapeTelegramHTML(site || "N/A");
}

function formatStatusLabel(status) {
  const s = String(status || "pending").trim();
  return escapeTelegramHTML(s.charAt(0).toUpperCase() + s.slice(1));
}

function formatOrderTelegramMessages(order) {
  const orderId = escapeTelegramHTML(order.orderId || "");
  const name = escapeTelegramHTML(order.name || "");
  const phone = escapeTelegramHTML(order.phone || "");
  const vibag = escapeTelegramHTML(order.vibag || "");
  const jela = escapeTelegramHTML(order.jela || "");
  const thana = escapeTelegramHTML(order.thana || "");
  const deliveryArea = formatDeliverySiteLabel(order.deliverySite);
  const note = typeof order.note === "string" ? order.note.trim() : "";

  const subtotal = Number(order.subtotal) || 0;
  const deliveryCharge = Number(order.deliveryCharge) || 0;
  const discount = Number(order.discount) || 0;
  const total = Number(order.total) || 0;
  const statusLabel = formatStatusLabel(order.status);

  const headerLines = [
    "🛍️ <b>নতুন অর্ডার এসেছে!</b>",
    "━━━━━━━━━━━━━━━━",
    `🆔 <b>Order ID:</b> <code>${orderId}</code>`,
    "",
    "👤 <b>Customer Information</b>",
    `নাম: ${name}`,
    `মোবাইল: <code>${phone}</code>`,
    "",
    "📍 <b>Delivery Address</b>",
    `বিভাগ: ${vibag}`,
    `জেলা: ${jela}`,
    `থানা: ${thana}`,
    `ডেলিভারি এরিয়া: ${deliveryArea}`,
    "━━━━━━━━━━━━━━━━",
    "🛒 <b>ORDER PRODUCTS</b>",
    ""
  ];

  const productBlocks = order.productItem.map((item, idx) => {
    const pName = escapeTelegramHTML(item?.productName || "পণ্য");
    const qty = Math.max(1, Number(item?.quantity) || 1);
    const price = Number(item?.productPrice) || 0;
    const lines = [
      `<b>${idx + 1}. ${pName}</b>`,
      `   পরিমাণ: ${qty}টি | দাম: ৳${price}`
    ];

    if (Array.isArray(item?.variants) && item.variants.length > 0) {
      const validVariants = item.variants
        .filter(v => v && (v.name || v.value))
        .map(v => `${escapeTelegramHTML(v.name || "")}: ${escapeTelegramHTML(v.value || "")}`);
      if (validVariants.length > 0) {
        lines.push(`   Variants: ${validVariants.join(", ")}`);
      }
    }

    if (item?.warranty && String(item.warranty).trim() !== "") {
      lines.push(`   Warranty: ${escapeTelegramHTML(String(item.warranty).trim())}`);
    }

    return lines.join("\n");
  });

  const footerLines = [
    "━━━━━━━━━━━━━━━━",
    "💰 <b>PAYMENT SUMMARY</b>",
    `Subtotal: ৳${subtotal}`,
    `Delivery Charge: ৳${deliveryCharge}`,
    `Discount: ৳${discount}`,
    `<b>Total: ৳${total}</b>`
  ];

  if (note) {
    footerLines.push("", `📝 <b>Customer Note:</b> ${escapeTelegramHTML(note)}`);
  }

  footerLines.push(
    "━━━━━━━━━━━━━━━━",
    `📌 <b>Order Status:</b> ${statusLabel}`
  );

  const headerText = headerLines.join("\n");
  const footerText = footerLines.join("\n");
  const fullMessage = `${headerText}\n${productBlocks.join("\n\n")}\n\n${footerText}`;

  if (fullMessage.length <= TELEGRAM_MAX_LENGTH) {
    return [fullMessage];
  }

  // ৪০০০ ক্যারেক্টারের বেশি হলে পণ্যের তালিকা নিরাপদভাবে ভাগ করা
  const messages = [];
  let currentChunk = headerText;

  for (const block of productBlocks) {
    const candidate = `${currentChunk}\n${block}\n`;
    if (candidate.length > TELEGRAM_MAX_LENGTH) {
      messages.push(currentChunk.trim());
      currentChunk = `🛒 <b>ORDER PRODUCTS (চলমান)</b>\n\n${block}\n`;
    } else {
      currentChunk = candidate;
    }
  }

  if (`${currentChunk}\n${footerText}`.length <= TELEGRAM_MAX_LENGTH) {
    messages.push(`${currentChunk}\n${footerText}`.trim());
  } else {
    messages.push(currentChunk.trim());
    messages.push(footerText.trim());
  }

  return messages;
}

async function sendTelegramMessages(botToken, chatId, messages) {
  let lastMessageId = null;

  for (const text of messages) {
    const res = await fetch(`https://api.telegram.org/bot${botToken}/sendMessage`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        chat_id: chatId,
        text,
        parse_mode: "HTML",
        disable_web_page_preview: true
      })
    });

    const data = await res.json().catch(() => null);
    if (!res.ok || !data || data.ok !== true) {
      const description = data?.description || `HTTP ${res.status}`;
      throw new Error(`Telegram API rejected message: ${description}`);
    }

    lastMessageId = data.result?.message_id ?? lastMessageId;
  }

  return lastMessageId;
}
