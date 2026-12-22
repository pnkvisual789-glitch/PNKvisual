import { PDFDocument } from "pdf-lib";

const PROJECT_ID = "pnk-visual-academy";
const FIREBASE_TOKEN_KEYS_URL = "https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com";
const FIRESTORE_BASE = `https://firestore.googleapis.com/v1/projects/${PROJECT_ID}/databases/(default)/documents`;

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Authorization, Content-Type",
  "Access-Control-Expose-Headers": "Content-Type, Content-Disposition, Content-Length, X-PNK-Preview-Pages"
};

let serviceTokenCache = { token: "", expiresAt: 0 };

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      ...corsHeaders,
      "Content-Type": "application/json",
      "Cache-Control": "no-store"
    }
  });
}

function decodeBase64Url(value) {
  let base64 = value.replace(/-/g, "+").replace(/_/g, "/");
  base64 += "=".repeat((4 - base64.length % 4) % 4);
  return JSON.parse(
    new TextDecoder().decode(
      Uint8Array.from(atob(base64), c => c.charCodeAt(0))
    )
  );
}

function bytesToBase64Url(bytes) {
  let binary = "";
  for (const b of bytes) binary += String.fromCharCode(b);
  return btoa(binary)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");
}

function textToBase64Url(value) {
  return bytesToBase64Url(new TextEncoder().encode(value));
}

async function verifyFirebaseToken(token) {
  const parts = token.split(".");
  if (parts.length !== 3) throw new Error("Invalid token");

  const header = decodeBase64Url(parts[0]);
  const payload = decodeBase64Url(parts[1]);

  if (header.alg !== "RS256" || !header.kid) {
    throw new Error("Invalid signing algorithm");
  }

  if (
    payload.aud !== PROJECT_ID ||
    payload.iss !== `https://securetoken.google.com/${PROJECT_ID}` ||
    !payload.sub ||
    (payload.user_id !== undefined && payload.sub !== payload.user_id)
  ) {
    throw new Error("Invalid Firebase identity");
  }

  const now = Math.floor(Date.now() / 1000);

  if (
    !Number.isFinite(payload.exp) ||
    payload.exp <= now ||
    !Number.isFinite(payload.iat) ||
    payload.iat > now + 60
  ) {
    throw new Error("Token expired or invalid");
  }

  const keyResponse = await fetch(FIREBASE_TOKEN_KEYS_URL);
  if (!keyResponse.ok) throw new Error("Unable to load Firebase keys");

  const keySet = await keyResponse.json();
  const jwk = keySet.keys.find(k => k.kid === header.kid);

  if (!jwk) throw new Error("Unknown signing key");

  const publicKey = await crypto.subtle.importKey(
    "jwk",
    jwk,
    {
      name: "RSASSA-PKCS1-v1_5",
      hash: "SHA-256"
    },
    false,
    ["verify"]
  );

  let signatureBase64 = parts[2]
    .replace(/-/g, "+")
    .replace(/_/g, "/");

  signatureBase64 += "=".repeat(
    (4 - signatureBase64.length % 4) % 4
  );

  const signature = Uint8Array.from(
    atob(signatureBase64),
    c => c.charCodeAt(0)
  );

  const valid = await crypto.subtle.verify(
    "RSASSA-PKCS1-v1_5",
    publicKey,
    signature,
    new TextEncoder().encode(`${parts[0]}.${parts[1]}`)
  );

  if (!valid) throw new Error("Invalid token signature");

  return payload;
}

function getToken(request) {
  const auth = request.headers.get("Authorization") || "";
  return auth.startsWith("Bearer ") ? auth.slice(7) : "";
}

async function getServiceAccessToken(env) {
  const now = Math.floor(Date.now() / 1000);

  if (
    serviceTokenCache.token &&
    serviceTokenCache.expiresAt > now + 60
  ) {
    return serviceTokenCache.token;
  }

  if (!env.FIREBASE_SERVICE_ACCOUNT_JSON) {
    throw new Error("Firebase service account secret is missing");
  }

  let account;

  try {
    account = JSON.parse(env.FIREBASE_SERVICE_ACCOUNT_JSON);
  } catch {
    throw new Error("Firebase service account secret is not valid JSON");
  }

  if (!account.client_email || !account.private_key) {
    throw new Error("Firebase service account JSON is incomplete");
  }

  const pem = account.private_key.replace(
    /-----BEGIN PRIVATE KEY-----|-----END PRIVATE KEY-----|\s/g,
    ""
  );

  const keyBytes = Uint8Array.from(
    atob(pem),
    c => c.charCodeAt(0)
  );

  const privateKey = await crypto.subtle.importKey(
    "pkcs8",
    keyBytes,
    {
      name: "RSASSA-PKCS1-v1_5",
      hash: "SHA-256"
    },
    false,
    ["sign"]
  );

  const iat = now;

  const header = textToBase64Url(
    JSON.stringify({ alg: "RS256", typ: "JWT" })
  );

  const claim = textToBase64Url(
    JSON.stringify({
      iss: account.client_email,
      scope: "https://www.googleapis.com/auth/datastore",
      aud: "https://oauth2.googleapis.com/token",
      iat,
      exp: iat + 3600
    })
  );

  const unsigned = `${header}.${claim}`;

  const sig = new Uint8Array(
    await crypto.subtle.sign(
      "RSASSA-PKCS1-v1_5",
      privateKey,
      new TextEncoder().encode(unsigned)
    )
  );

  const assertion = `${unsigned}.${bytesToBase64Url(sig)}`;

  const form = new URLSearchParams({
    grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
    assertion
  });

  const response = await fetch(
    "https://oauth2.googleapis.com/token",
    {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded"
      },
      body: form
    }
  );

  const data = await response.json();

  if (!response.ok || !data.access_token) {
    throw new Error("Firebase service account authentication failed");
  }

  serviceTokenCache = {
    token: data.access_token,
    expiresAt: now + Number(data.expires_in || 3600)
  };

  return data.access_token;
}

function decodeFirestoreValue(v) {
  if (!v || typeof v !== "object") return null;
  if ("stringValue" in v) return v.stringValue;
  if ("integerValue" in v) return Number(v.integerValue);
  if ("doubleValue" in v) return Number(v.doubleValue);
  if ("booleanValue" in v) return v.booleanValue;
  if ("timestampValue" in v) return v.timestampValue;
  if ("nullValue" in v) return null;

  if ("mapValue" in v) {
    return decodeFirestoreFields(v.mapValue.fields || {});
  }

  if ("arrayValue" in v) {
    return (v.arrayValue.values || []).map(decodeFirestoreValue);
  }

  return null;
}

function decodeFirestoreFields(fields = {}) {
  const out = {};
  for (const [k, v] of Object.entries(fields)) {
    out[k] = decodeFirestoreValue(v);
  }
  return out;
}

function encodeFirestoreValue(v) {
  if (v === null || v === undefined) return { nullValue: null };
  if (typeof v === "string") return { stringValue: v };
  if (typeof v === "boolean") return { booleanValue: v };

  if (typeof v === "number") {
    return Number.isInteger(v)
      ? { integerValue: String(v) }
      : { doubleValue: v };
  }

  if (Array.isArray(v)) {
    return {
      arrayValue: {
        values: v.map(encodeFirestoreValue)
      }
    };
  }

  if (typeof v === "object") {
    return {
      mapValue: {
        fields: Object.fromEntries(
          Object.entries(v).map(([k, x]) => [
            k,
            encodeFirestoreValue(x)
          ])
        )
      }
    };
  }

  throw new Error("Unsupported Firestore value");
}

function encodeFields(obj) {
  return Object.fromEntries(
    Object.entries(obj).map(([k, v]) => [
      k,
      encodeFirestoreValue(v)
    ])
  );
}

async function adminFirestoreGet(env, path) {
  const token = await getServiceAccessToken(env);

  const r = await fetch(`${FIRESTORE_BASE}/${path}`, {
    headers: {
      Authorization: `Bearer ${token}`
    }
  });

  if (r.status === 404) return null;
  if (!r.ok) throw new Error(`Firestore read failed (${r.status})`);

  const doc = await r.json();

  return {
    name: doc.name,
    updateTime: doc.updateTime,
    data: decodeFirestoreFields(doc.fields || {})
  };
}

async function adminFirestoreCreate(env, path, data) {
  const token = await getServiceAccessToken(env);

  const r = await fetch(`${FIRESTORE_BASE}/${path}`, {
    method: "PATCH",
    headers: {
      Authorization: `Bearer ${token}`,
      "Content-Type": "application/json"
    },
    body: JSON.stringify({
      fields: encodeFields(data),
      currentDocument: { exists: false }
    })
  });

  if (!r.ok) {
    const detail = await r.text();

    if (r.status === 409 || r.status === 400) {
      throw new Error("Firestore document already exists or could not be created");
    }

    throw new Error(
      `Firestore write failed (${r.status}): ${detail.slice(0, 250)}`
    );
  }

  return r.json();
}

async function adminFirestoreCommit(env, writes) {
  const token = await getServiceAccessToken(env);

  const r = await fetch(`${FIRESTORE_BASE}:commit`, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${token}`,
      "Content-Type": "application/json"
    },
    body: JSON.stringify({ writes })
  });

  if (!r.ok) {
    const detail = await r.text();
    throw new Error(
      `Atomic Firestore commit failed (${r.status}): ${detail.slice(0, 220)}`
    );
  }

  return r.json();
}

function firestoreWrite(path, data, precondition) {
  const write = {
    update: {
      name: `${FIRESTORE_BASE}/${path}`,
      fields: encodeFields(data)
    }
  };

  if (precondition) write.currentDocument = precondition;
  return write;
}

async function adminFirestorePatch(env, path, data) {
  const token = await getServiceAccessToken(env);

  const r = await fetch(
    `${FIRESTORE_BASE}/${path}?${Object.keys(data)
      .map(k => `updateMask.fieldPaths=${encodeURIComponent(k)}`)
      .join("&")}`,
    {
      method: "PATCH",
      headers: {
        Authorization: `Bearer ${token}`,
        "Content-Type": "application/json"
      },
      body: JSON.stringify({
        fields: encodeFields(data)
      })
    }
  );

  if (!r.ok) {
    throw new Error(`Firestore update failed (${r.status})`);
  }

  return r.json();
}

async function firestoreDocument(path, token) {
  const r = await fetch(`${FIRESTORE_BASE}/${path}`, {
    headers: {
      Authorization: `Bearer ${token}`
    }
  });

  if (r.status === 404) return null;
  if (!r.ok) throw new Error("Firestore permission/read error");

  return r.json();
}

async function isAdmin(uid, token) {
  const doc = await firestoreDocument(
    `admins/${encodeURIComponent(uid)}`,
    token
  );

  return doc?.fields?.role?.stringValue === "admin";
}

async function hasPremium(uid, token) {
  const doc = await firestoreDocument(
    `users/${encodeURIComponent(uid)}/entitlements/premium`,
    token
  );

  if (doc?.fields?.active?.booleanValue !== true) return false;

  const expiry =
    doc?.fields?.expiresAt?.timestampValue ||
    doc?.fields?.expiresAt?.stringValue;

  return !expiry || Date.parse(expiry) > Date.now();
}

function getBucket(env, type) {
  if (type === "free") {
    return {
      bucket: env.B2_FREE_BUCKET,
      keyId: env.B2_FREE_KEY_ID,
      secret: env.B2_FREE_APPLICATION_KEY
    };
  }

  if (type === "premium") {
    return {
      bucket: env.B2_PREMIUM_BUCKET,
      keyId: env.B2_PREMIUM_KEY_ID,
      secret: env.B2_PREMIUM_APPLICATION_KEY
    };
  }

  throw new Error("Invalid file type");
}

function awsEncode(value) {
  return encodeURIComponent(value).replace(
    /[!'()*]/g,
    c => "%" + c.charCodeAt(0).toString(16).toUpperCase()
  );
}

async function sha256Hex(data) {
  const hash = await crypto.subtle.digest("SHA-256", data);

  return [...new Uint8Array(hash)]
    .map(b => b.toString(16).padStart(2, "0"))
    .join("");
}

async function hmacBytes(key, data) {
  const cryptoKey = await crypto.subtle.importKey(
    "raw",
    key,
    {
      name: "HMAC",
      hash: "SHA-256"
    },
    false,
    ["sign"]
  );

  return new Uint8Array(
    await crypto.subtle.sign(
      "HMAC",
      cryptoKey,
      new TextEncoder().encode(data)
    )
  );
}

function hex(bytes) {
  return [...bytes]
    .map(b => b.toString(16).padStart(2, "0"))
    .join("");
}

function safeEqual(a, b) {
  if (
    typeof a !== "string" ||
    typeof b !== "string" ||
    a.length !== b.length
  ) {
    return false;
  }

  let diff = 0;

  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }

  return diff === 0;
}

async function b2Request(env, type, method, key, body, contentType) {
  const config = getBucket(env, type);

  if (
    !config.bucket ||
    !config.keyId ||
    !config.secret ||
    !env.B2_ENDPOINT
  ) {
    throw new Error("Backblaze configuration missing");
  }

  const endpoint = String(env.B2_ENDPOINT)
    .trim()
    .replace(/^https?:\/\//i, "")
    .replace(/\/+$/, "")
    .trim();

  if (!endpoint || /\s/.test(endpoint)) {
    throw new Error("Invalid B2 endpoint");
  }

  const region = endpoint.split(".")[1];

  if (!region) throw new Error("Invalid B2 endpoint region");

  const encodedKey = key.split("/").map(awsEncode).join("/");
  const canonicalUri = `/${awsEncode(config.bucket)}/${encodedKey}`;
  const host = endpoint;
  const url = `https://${host}${canonicalUri}`;

  const amzDate = new Date()
    .toISOString()
    .replace(/[:-]|\.\d{3}/g, "");

  const dateStamp = amzDate.slice(0, 8);
  const payloadHash = await sha256Hex(body || new Uint8Array());

  const signedHeaders =
    "host;x-amz-content-sha256;x-amz-date";

  const canonicalHeaders =
    `host:${host}\n` +
    `x-amz-content-sha256:${payloadHash}\n` +
    `x-amz-date:${amzDate}\n`;

  const canonicalRequest = [
    method,
    canonicalUri,
    "",
    canonicalHeaders,
    signedHeaders,
    payloadHash
  ].join("\n");

  const scope = `${dateStamp}/${region}/s3/aws4_request`;

  const stringToSign = [
    "AWS4-HMAC-SHA256",
    amzDate,
    scope,
    await sha256Hex(
      new TextEncoder().encode(canonicalRequest)
    )
  ].join("\n");

  const dateKey = await hmacBytes(
    new TextEncoder().encode("AWS4" + config.secret),
    dateStamp
  );

  const regionKey = await hmacBytes(dateKey, region);
  const serviceKey = await hmacBytes(regionKey, "s3");
  const signingKey = await hmacBytes(serviceKey, "aws4_request");

  const signature = hex(
    await hmacBytes(signingKey, stringToSign)
  );

  const headers = {
    "x-amz-date": amzDate,
    "x-amz-content-sha256": payloadHash,
    Authorization:
      `AWS4-HMAC-SHA256 Credential=${config.keyId}/${scope}, SignedHeaders=${signedHeaders}, Signature=${signature}`
  };

  if (contentType) headers["Content-Type"] = contentType;

  return fetch(url, {
    method,
    headers,
    body: method === "PUT" ? body : undefined
  });
}

function validKey(key) {
  return (
    typeof key === "string" &&
    key.startsWith("pdf/") &&
    key.length <= 900 &&
    !key.split("/").some(
      part => part === ".." || part === ""
    )
  );
}

function activeOffer(data) {
  const now = Date.now();

  const start = data.offerStart
    ? Date.parse(data.offerStart)
    : NaN;

  const end = data.offerEnd
    ? Date.parse(data.offerEnd)
    : NaN;

  const inWindow =
    (!Number.isFinite(start) || start <= now) &&
    (!Number.isFinite(end) || end >= now);

  const offer = Number(data.offerPrice);

  return inWindow && Number.isFinite(offer) && offer > 0
    ? offer
    : Number(data.price);
}

function rupeesToPaise(value) {
  const n = Number(value);

  if (!Number.isFinite(n) || n < 0 || n > 1000000) {
    throw new Error("Invalid price configured by admin");
  }

  return Math.round(n * 100);
}

async function razorpayRequest(env, path, options = {}) {
  if (!env.RAZORPAY_KEY_ID || !env.RAZORPAY_KEY_SECRET) {
    throw new Error("Razorpay configuration missing");
  }

  const auth = btoa(
    `${env.RAZORPAY_KEY_ID}:${env.RAZORPAY_KEY_SECRET}`
  );

  const r = await fetch(
    `https://api.razorpay.com/v1${path}`,
    {
      ...options,
      headers: {
        Authorization: `Basic ${auth}`,
        "Content-Type": "application/json",
        ...(options.headers || {})
      }
    }
  );

  const data = await r.json();

  if (!r.ok) {
    throw new Error(
      data?.error?.description ||
      `Razorpay request failed (${r.status})`
    );
  }

  return data;
}

function safeDocId(value) {
  return (
    typeof value === "string" &&
    /^[A-Za-z0-9_-]{1,180}$/.test(value)
  );
}

async function getCheckoutProduct(env, body) {
  if (body.productType === "pdf") {
    if (!safeDocId(body.productId)) {
      throw new Error("Invalid PDF ID");
    }

    const doc = await adminFirestoreGet(
      env,
      `studyNotes/${body.productId}`
    );

    if (
      !doc ||
      doc.data.type !== "premium" ||
      !validKey(doc.data.key)
    ) {
      throw new Error("Premium PDF not found");
    }

    return {
      productType: "pdf",
      productId: body.productId,
      title: String(doc.data.title || "PDF").slice(0, 100),
      amount: rupeesToPaise(activeOffer(doc.data)),
      accessDays: Math.max(
        1,
        Math.min(3650, Number(doc.data.accessDays || 30))
      )
    };
  }

  if (body.productType === "test") {
    if (!safeDocId(body.productId)) {
      throw new Error("Invalid Test ID");
    }

    const doc = await adminFirestoreGet(
      env,
      `premiumTestCatalog/${body.productId}`
    );

    if (
      !doc ||
      doc.data.active !== true ||
      doc.data.published !== true ||
      doc.data.access !== "premium"
    ) {
      throw new Error(
        "Premium Test not found, unpublished, or not marked as paid"
      );
    }

    return {
      productType: "test",
      productId: body.productId,
      title: String(doc.data.title || "Premium Test").slice(0, 100),
      amount: rupeesToPaise(activeOffer(doc.data)),
      accessDays: Math.max(
        1,
        Math.min(3650, Number(doc.data.accessDays || 365))
      )
    };
  }

  if (body.productType === "membership") {
    const planKey = String(body.planKey || "");

    if (!["monthly", "yearly", "custom"].includes(planKey)) {
      throw new Error("Invalid membership plan");
    }

    const doc = await adminFirestoreGet(
      env,
      "siteSettings/learningPlans"
    );

    if (!doc) throw new Error("Membership plans are not configured");

    const d = doc.data;

    if (
      planKey === "custom" &&
      d.customEnabled !== true
    ) {
      throw new Error("Custom membership is not available");
    }

    const prefix =
      planKey === "monthly"
        ? "monthly"
        : planKey === "yearly"
          ? "yearly"
          : "custom";

    const days =
      planKey === "monthly"
        ? 30
        : planKey === "yearly"
          ? 365
          : Math.max(
              1,
              Math.min(3650, Number(d.customDays || 90))
            );

    return {
      productType: "membership",
      planKey,
      title: String(
        d[`${prefix}Name`] || `${planKey} membership`
      ).slice(0, 100),
      amount: rupeesToPaise(d[`${prefix}Price`]),
      accessDays: days
    };
  }

  throw new Error("Unsupported product type");
}

async function requireUser(request) {
  const token = getToken(request);

  if (!token) throw new Error("Login required");

  return verifyFirebaseToken(token);
}

export default {
  async fetch(request, env) {
    if (request.method === "OPTIONS") {
      return new Response(null, {
        status: 204,
        headers: corsHeaders
      });
    }

    const url = new URL(request.url);

    try {
      // FIREBASE TOKEN VERIFICATION
      if (
        url.pathname === "/verify" &&
        request.method === "POST"
      ) {
        const token = getToken(request);

        if (!token) {
          return json(
            {
              verified: false,
              error: "Login token required"
            },
            401
          );
        }

        const user = await verifyFirebaseToken(token);

        return json({
          verified: true,
          uid: user.sub,
          email: user.email || null,
          emailVerified: user.email_verified === true
        });
      }

      // PUBLIC PDF PREVIEW
      if (
        url.pathname === "/preview" &&
        request.method === "GET"
      ) {
        const type = url.searchParams.get("type");
        const key = url.searchParams.get("key");
        const pdfId =
          url.searchParams.get("itemId") ||
          url.searchParams.get("noteId");

        if (!safeDocId(pdfId)) {
          return json({ error: "Valid PDF ID required" }, 400);
        }

        if (!validKey(key)) {
          return json({ error: "Invalid file key" }, 400);
        }

        if (type !== "free" && type !== "premium") {
          return json({ error: "Invalid PDF type" }, 400);
        }

        const pdfDoc = await adminFirestoreGet(
          env,
          `studyNotes/${pdfId}`
        );

        if (
          !pdfDoc ||
          pdfDoc.data.key !== key ||
          pdfDoc.data.type !== type
        ) {
          return json(
            { error: "PDF record does not match this file" },
            404
          );
        }

        const requestedPages = Number(
          pdfDoc.data.previewPages || 5
        );

        const previewPages = Number.isFinite(requestedPages)
          ? Math.max(1, Math.min(10, Math.floor(requestedPages)))
          : 5;

        const result = await b2Request(
          env,
          type,
          "GET",
          key
        );

        if (!result.ok) {
          const detail = await result.text().catch(() => "");
          return json(
            {
              error: "PDF not found or download failed",
              b2Status: result.status,
              detail: detail.slice(0, 300)
            },
            502
          );
        }

        let sourcePdf;

        try {
          const sourceBytes = new Uint8Array(
            await result.arrayBuffer()
          );

          if (sourceBytes.length === 0) {
            return json({
              error: "Backblaze returned an empty file",
              diagnostic: "EMPTY_FILE"
            }, 422);
          }

          const headerText = new TextDecoder().decode(
            sourceBytes.slice(0, 1024)
          );

          if (!headerText.includes("%PDF-")) {
            return json({
              error: "Backblaze response is not a PDF",
              diagnostic: "PDF_HEADER_MISSING",
              fileSize: sourceBytes.length,
              contentType:
                result.headers.get("content-type") || "unknown"
            }, 422);
          }

          sourcePdf = await PDFDocument.load(sourceBytes, {
            ignoreEncryption: false
          });

        } catch (error) {
          return json({
            error: "PDF parsing failed",
            diagnostic: "PDF_PARSE_ERROR",
            detail: String(error?.message || error).slice(0, 300)
          }, 422);
        }

        const count = Math.min(
          previewPages,
          sourcePdf.getPageCount()
        );

        if (count < 1) {
          return json(
            { error: "PDF has no pages" },
            422
          );
        }

        const previewPdf = await PDFDocument.create();

        const copiedPages = await previewPdf.copyPages(
          sourcePdf,
          Array.from({ length: count }, (_, index) => index)
        );

        for (const page of copiedPages) {
          previewPdf.addPage(page);
        }

        const previewBytes = await previewPdf.save();

        return new Response(previewBytes, {
          status: 200,
          headers: {
            ...corsHeaders,
            "Content-Type": "application/pdf",
            "Content-Disposition": "inline; filename=pnk-preview.pdf",
            "Cache-Control": "private, no-store",
            "X-PNK-Preview-Pages": String(count)
          }
        });
      }

      // LOGIN REQUIRED FOR REMAINING ROUTES
      const user = await requireUser(request);
      const uid = user.sub;

      // CREATE RAZORPAY ORDER
      if (
        url.pathname === "/payment/create-order" &&
        request.method === "POST"
      ) {
        const body = await request.json();
        const product = await getCheckoutProduct(env, body);

        if (product.amount < 100) {
          return json(
            {
              error: "This item is free or its price is not configured"
            },
            400
          );
        }

        const order = await razorpayRequest(
          env,
          "/orders",
          {
            method: "POST",
            body: JSON.stringify({
              amount: product.amount,
              currency: "INR",
              receipt: `pnk_${crypto.randomUUID()
                .replace(/-/g, "")
                .slice(0, 24)}`,
              notes: {
                uid,
                productType: product.productType,
                productId: product.productId || "",
                planKey: product.planKey || ""
              }
            })
          }
        );

        await adminFirestoreCreate(
          env,
          `paymentOrders/${order.id}`,
          {
            uid,
            orderId: order.id,
            productType: product.productType,
            productId: product.productId || "",
            planKey: product.planKey || "",
            title: product.title,
            amount: product.amount,
            currency: "INR",
            accessDays: product.accessDays,
            status: "created",
            createdAt: new Date().toISOString()
          }
        );

        return json({
          success: true,
          keyId: env.RAZORPAY_KEY_ID,
          orderId: order.id,
          amount: order.amount,
          currency: order.currency,
          name: "PNK Visual Academy",
          description: product.title
        });
      }

      // VERIFY RAZORPAY PAYMENT
      if (
        url.pathname === "/payment/verify" &&
        request.method === "POST"
      ) {
        const body = await request.json();

        const orderId = String(body.order_id || "");
        const paymentId = String(body.payment_id || "");
        const signature = String(body.signature || "");

        if (
          !/^order_[A-Za-z0-9]+$/.test(orderId) ||
          !/^pay_[A-Za-z0-9]+$/.test(paymentId) ||
          !/^[a-f0-9]{64}$/i.test(signature)
        ) {
          return json(
            { error: "Invalid payment details" },
            400
          );
        }

        const orderDoc = await adminFirestoreGet(
          env,
          `paymentOrders/${orderId}`
        );

        if (!orderDoc || orderDoc.data.uid !== uid) {
          return json(
            { error: "Order not found for this account" },
            404
          );
        }

        if (orderDoc.data.status === "paid") {
          if (orderDoc.data.paymentId === paymentId) {
            return json({
              success: true,
              alreadyVerified: true
            });
          }

          return json(
            { error: "This order has already been used" },
            409
          );
        }

        const expected = hex(
          await hmacBytes(
            new TextEncoder().encode(env.RAZORPAY_KEY_SECRET),
            `${orderId}|${paymentId}`
          )
        );

        if (!safeEqual(expected, signature.toLowerCase())) {
          return json(
            { error: "Payment signature verification failed" },
            400
          );
        }

        const [payment, razorOrder] = await Promise.all([
          razorpayRequest(
            env,
            `/payments/${encodeURIComponent(paymentId)}`
          ),
          razorpayRequest(
            env,
            `/orders/${encodeURIComponent(orderId)}`
          )
        ]);

        if (
          payment.order_id !== orderId ||
          payment.status !== "captured" ||
          Number(payment.amount) !== Number(orderDoc.data.amount) ||
          payment.currency !== "INR" ||
          Number(razorOrder.amount) !== Number(orderDoc.data.amount) ||
          razorOrder.currency !== "INR" ||
          razorOrder.status !== "paid"
        ) {
          return json(
            {
              error: "Payment is not captured or order/payment details do not match"
            },
            400
          );
        }

        const productType = orderDoc.data.productType;

        if (!["pdf", "test", "membership"].includes(productType)) {
          return json(
            { error: "Unknown order product type" },
            400
          );
        }

        const days = Math.max(
          1,
          Math.min(3650, Number(orderDoc.data.accessDays || 30))
        );

        const now = Date.now();

        const oldPath =
          productType === "pdf"
            ? `users/${encodeURIComponent(uid)}/entitlements/pdfs_${orderDoc.data.productId}`
            : productType === "test"
              ? `users/${encodeURIComponent(uid)}/entitlements/tests_${orderDoc.data.productId}`
              : `users/${encodeURIComponent(uid)}/entitlements/premium`;

        const old = await adminFirestoreGet(env, oldPath);

        const oldExpiry =
          old?.data?.active && old.data.expiresAt
            ? Date.parse(old.data.expiresAt)
            : 0;

        const base = Math.max(
          now,
          Number.isFinite(oldExpiry) ? oldExpiry : 0
        );

        const expiresAt = new Date(
          base + days * 86400000
        ).toISOString();

        const common = {
          active: true,
          expiresAt,
          grantedAt: new Date().toISOString(),
          source: "razorpay",
          orderId,
          paymentId,
          amount: Number(payment.amount),
          currency: "INR"
        };

        const entitlement =
          productType === "pdf"
            ? {
                ...common,
                pdfId: orderDoc.data.productId
              }
            : productType === "test"
              ? {
                  ...common,
                  testId: orderDoc.data.productId
                }
              : {
                  ...common,
                  planKey: orderDoc.data.planKey
                };

        const writes = [
          firestoreWrite(
            oldPath,
            entitlement,
            old?.updateTime
              ? { updateTime: old.updateTime }
              : { exists: false }
          ),
          {
            update: {
              name: `${FIRESTORE_BASE}/paymentOrders/${orderId}`,
              fields: encodeFields({
                status: "paid",
                paymentId,
                verifiedAt: new Date().toISOString()
              })
            },
            updateMask: {
              fieldPaths: [
                "status",
                "paymentId",
                "verifiedAt"
              ]
            },
            currentDocument: {
              updateTime: orderDoc.updateTime
            }
          },
          {
            update: {
              name: `${FIRESTORE_BASE}/verifiedPayments/${paymentId}`,
              fields: encodeFields({
                uid,
                orderId,
                paymentId,
                amount: Number(payment.amount),
                verifiedAt: new Date().toISOString()
              })
            },
            currentDocument: {
              exists: false
            }
          }
        ];

        try {
          await adminFirestoreCommit(env, writes);
        } catch (e) {
          const fresh = await adminFirestoreGet(
            env,
            `paymentOrders/${orderId}`
          );

          if (
            fresh?.data?.status === "paid" &&
            fresh.data.paymentId === paymentId
          ) {
            return json({
              success: true,
              alreadyVerified: true
            });
          }

          return json(
            {
              error: "Payment was checked but access update needs retry. Contact support; do not pay again."
            },
            409
          );
        }

        return json({
          success: true,
          message: "Payment verified and access granted"
        });
      }

      // ADMIN PDF UPLOAD
      if (
        url.pathname === "/upload" &&
        request.method === "POST"
      ) {
        if (!(await isAdmin(uid, getToken(request)))) {
          return json(
            { error: "Admin access required" },
            403
          );
        }

        const form = await request.formData();
        const file = form.get("file");
        const type = form.get("type");

        if (!file || typeof file.arrayBuffer !== "function") {
          return json(
            { error: "PDF file required" },
            400
          );
        }

        if (type !== "free" && type !== "premium") {
          return json(
            { error: "Invalid PDF type" },
            400
          );
        }

        if (file.size > 20 * 1024 * 1024) {
          return json(
            { error: "Maximum PDF size is 20 MB" },
            413
          );
        }

        if (
          file.type !== "application/pdf" &&
          !file.name.toLowerCase().endsWith(".pdf")
        ) {
          return json(
            { error: "Only PDF files are allowed" },
            400
          );
        }

        const existingKey = form.get("key");

        const safeName = file.name.replace(
          /[^a-zA-Z0-9._-]/g,
          "_"
        );

        const key = existingKey
          ? String(existingKey)
          : `pdf/${crypto.randomUUID()}-${safeName}`;

        if (!validKey(key)) {
          return json(
            { error: "Invalid file key" },
            400
          );
        }

        const bytes = new Uint8Array(
          await file.arrayBuffer()
        );

        const result = await b2Request(
          env,
          type,
          "PUT",
          key,
          bytes,
          "application/pdf"
        );

        if (!result.ok) {
          let b2Detail = "";

          try {
            b2Detail = (await result.clone().text()).slice(0, 700);
          } catch (_) {}

          return json(
            {
              error: "Backblaze upload failed",
              status: result.status,
              detail: b2Detail || "No response detail"
            },
            502
          );
        }

        return json({
          success: true,
          type,
          key,
          message: "PDF uploaded successfully"
        });
      }

      // ADMIN PDF DELETE
      if (
        url.pathname === "/delete" &&
        request.method === "POST"
      ) {
        if (!(await isAdmin(uid, getToken(request)))) {
          return json(
            { error: "Admin access required" },
            403
          );
        }

        const { type, key } = await request.json();

        if (!validKey(key)) {
          return json(
            { error: "Invalid file key" },
            400
          );
        }

        const result = await b2Request(
          env,
          type,
          "DELETE",
          key
        );

        if (!result.ok) {
          return json(
            {
              error: "Backblaze delete failed",
              status: result.status
            },
            502
          );
        }

        return json({
          success: true,
          message: "PDF deleted"
        });
      }

      // FULL PDF DOWNLOAD
      if (
        url.pathname === "/download" &&
        request.method === "GET"
      ) {
        const type = url.searchParams.get("type");
        const key = url.searchParams.get("key");

        const pdfId =
          url.searchParams.get("itemId") ||
          url.searchParams.get("noteId");

        if (!safeDocId(pdfId)) {
          return json(
            { error: "Valid PDF ID required" },
            400
          );
        }

        if (!validKey(key)) {
          return json(
            { error: "Invalid file key" },
            400
          );
        }

        if (type !== "free" && type !== "premium") {
          return json(
            { error: "Invalid PDF type" },
            400
          );
        }

        const pdfDoc = await adminFirestoreGet(
          env,
          `studyNotes/${pdfId}`
        );

        if (
          !pdfDoc ||
          pdfDoc.data.key !== key ||
          pdfDoc.data.type !== type
        ) {
          return json(
            { error: "PDF record does not match this file" },
            404
          );
        }

        const admin = await isAdmin(uid, getToken(request));

        if (type === "premium" && !admin) {
          const itemEnt = await adminFirestoreGet(
            env,
            `users/${encodeURIComponent(uid)}/entitlements/pdfs_${pdfId}`
          );

          const itemExpiry = itemEnt?.data?.expiresAt
            ? Date.parse(itemEnt.data.expiresAt)
            : 0;

          const itemActive =
            !!itemEnt?.data?.active &&
            (!itemExpiry || itemExpiry > Date.now());

          if (
            !itemActive &&
            !(await hasPremium(uid, getToken(request)))
          ) {
            return json(
              { error: "Premium PDF access required" },
              403
            );
          }
        }

        const result = await b2Request(
          env,
          type,
          "GET",
          key
        );

        if (!result.ok) {
          return json(
            {
              error: "PDF not found or download failed",
              status: result.status
            },
            404
          );
        }

        return new Response(result.body, {
          status: 200,
          headers: {
            ...corsHeaders,
            "Content-Type": "application/pdf",
            "Content-Disposition": "attachment",
            "Cache-Control": "private, no-store"
          }
        });
      }

      // ADMIN SAVE
      if (
        url.pathname === "/admin/save" &&
        request.method === "POST"
      ) {
        if (!(await isAdmin(uid, getToken(request)))) {
          return json(
            { error: "Admin access required" },
            403
          );
        }

        const body = await request.json();
        const collectionName = String(body.collection || "");
        const id = String(body.id || "");
        const data = body.data;

        const allowedCollections = new Set([
          "siteSettings",
          "videos",
          "examCategories",
          "premiumTestCatalog"
        ]);

        if (!allowedCollections.has(collectionName)) {
          return json(
            {
              error: "This collection cannot be edited through this API"
            },
            400
          );
        }

        if (!safeDocId(id)) {
          return json(
            { error: "Invalid document ID" },
            400
          );
        }

        if (
          !data ||
          typeof data !== "object" ||
          Array.isArray(data)
        ) {
          return json(
            { error: "Invalid save data" },
            400
          );
        }

        if (JSON.stringify(data).length > 700000) {
          return json(
            { error: "Save data is too large" },
            413
          );
        }

        const clean = { ...data };

        delete clean.__proto__;
        delete clean.entitlements;
        delete clean.role;
        delete clean.uid;
        delete clean.createdBy;

        if (collectionName === "siteSettings") {
          const allowedIds = new Set([
            "learningPlans",
            "mockHub",
            "homeVisibility",
            "examTestPlans",
            "homepageBanner"
          ]);

          if (!allowedIds.has(id)) {
            return json(
              { error: "Unknown settings document" },
              400
            );
          }

          if (id === "learningPlans") {
            for (const field of [
              "monthlyPrice",
              "yearlyPrice",
              "customPrice"
            ]) {
              const n = Number(clean[field]);

              if (
                !Number.isFinite(n) ||
                n < 0 ||
                n > 1000000
              ) {
                return json(
                  { error: `Invalid ${field}` },
                  400
                );
              }
            }

            const days = Number(clean.customDays || 90);

            if (
              !Number.isInteger(days) ||
              days < 1 ||
              days > 3650
            ) {
              return json(
                {
                  error: "Custom duration must be 1–3650 days"
                },
                400
              );
            }

            clean.customEnabled =
              clean.customEnabled === true;
          }

          if (id === "homepageBanner") {
            if (
              clean.image &&
              !/^https:\/\//i.test(String(clean.image))
            ) {
              return json(
                {
                  error: "Banner image must use HTTPS"
                },
                400
              );
            }

            for (const f of [
              "title",
              "text",
              "image",
              "buttonText",
              "buttonLink"
            ]) {
              if (clean[f] !== undefined) {
                clean[f] = String(clean[f]).slice(0, 1000);
              }
            }

            clean.enabled = clean.enabled === true;
          }
        }

        if (collectionName === "videos") {
          if (
            !String(clean.title || "").trim() ||
            !/^https:\/\/(www\.)?(youtube\.com|youtu\.be)\//i.test(
              String(clean.url || "")
            )
          ) {
            return json(
              {
                error: "Video title and a valid HTTPS YouTube URL are required"
              },
              400
            );
          }

          clean.title = String(clean.title)
            .trim()
            .slice(0, 180);

          clean.active = clean.active !== false;
        }

        if (collectionName === "examCategories") {
          if (!String(clean.name || "").trim()) {
            return json(
              { error: "Exam category name is required" },
              400
            );
          }

          clean.name = String(clean.name)
            .trim()
            .slice(0, 100);

          clean.active = clean.active !== false;
          clean.custom = true;
        }

        if (collectionName === "premiumTestCatalog") {
          if (
            !String(clean.title || "").trim() ||
            !String(clean.exam || "").trim()
          ) {
            return json(
              {
                error: "Test title and exam are required"
              },
              400
            );
          }

          if (
            !Array.isArray(clean.questions) ||
            clean.questions.length < 1 ||
            clean.questions.length > 500
          ) {
            return json(
              {
                error: "Test must contain 1–500 questions"
              },
              400
            );
          }

          for (let i = 0; i < clean.questions.length; i++) {
            const q = clean.questions[i];

            const opts =
              q?.optionsHi ||
              q?.oHi ||
              q?.options;

            const answer = Number(
              q?.correctIndex ??
              q?.answer ??
              q?.a
            );

            if (
              !q ||
              typeof q !== "object" ||
              !Array.isArray(opts) ||
              opts.length !== 4 ||
              !Number.isInteger(answer) ||
              answer < 0 ||
              answer > 3
            ) {
              return json(
                {
                  error: `Question ${i + 1} is invalid`
                },
                400
              );
            }
          }

          const price = Number(clean.price || 0);
          const offer = Number(clean.offerPrice || 0);

          if (
            !Number.isFinite(price) ||
            price < 0 ||
            price > 1000000 ||
            !Number.isFinite(offer) ||
            offer < 0 ||
            offer > 1000000
          ) {
            return json(
              { error: "Invalid test price" },
              400
            );
          }

          if (
            !["free", "login", "premium"].includes(clean.access)
          ) {
            return json(
              { error: "Invalid test access type" },
              400
            );
          }

          clean.active = clean.published === true;
          clean.updatedAt = new Date().toISOString();
        }

        if (
          collectionName === "siteSettings" &&
          id === "examTestPlans"
        ) {
          const existing = await adminFirestoreGet(
            env,
            "siteSettings/examTestPlans"
          );

          const merged = {
            ...(existing?.data || {})
          };

          for (const [examName, limits] of Object.entries(clean)) {
            if (examName === "updatedAt") continue;

            if (
              !limits ||
              typeof limits !== "object" ||
              Array.isArray(limits)
            ) {
              return json(
                { error: "Invalid exam test plan" },
                400
              );
            }

            merged[examName] = {
              fullCount: Math.max(
                0,
                Math.min(
                  10000,
                  Math.floor(Number(limits.fullCount || 0))
                )
              ),
              subjectCount: Math.max(
                0,
                Math.min(
                  10000,
                  Math.floor(Number(limits.subjectCount || 0))
                )
              )
            };
          }

          clean.examTestPlans = merged;
          delete clean.updatedAt;
        }

        clean.updatedAt = new Date().toISOString();

        await adminFirestorePatch(
          env,
          `${collectionName}/${id}`,
          clean
        );

        return json({
          success: true,
          collection: collectionName,
          id
        });
      }

      return json(
        { error: "Not found" },
        404
      );

    } catch (error) {
      return json(
        {
          error: error.message || "Server error"
        },
        500
      );
    }
  }
};
