
import express from "express";
import helmet from "helmet";
import pg from "pg";
import rateLimit from "express-rate-limit";
import session from "express-session";
import connectPgSimple from "connect-pg-simple";
import { timingSafeEqual, createHmac } from "node:crypto";

const { Pool } = pg;
const app = express();
const port = process.env.PORT || 3000;

if (!process.env.DATABASE_URL) {
  throw new Error("DATABASE_URL is required");
}

if (!process.env.SESSION_SECRET) {
  throw new Error("SESSION_SECRET is required");
}

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: { rejectUnauthorized: false }
});

const PgSession = connectPgSimple(session);

app.set("trust proxy", 1);

app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: "1mb" }));
app.use(express.text({
  type: ["text/csv", "text/plain"],
  limit: "20mb"
}));

app.use(session({
  store: new PgSession({
    pool,
    createTableIfMissing: true
  }),
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    secure: process.env.NODE_ENV === "production",
    sameSite: "strict",
    maxAge: 30 * 60 * 1000
  }
}));

app.use(express.static("public"));

app.use("/api/", rateLimit({
  windowMs: 60_000,
  limit: 120,
  standardHeaders: "draft-7",
  legacyHeaders: false,
  skip: (req) => req.path === "/health"
}));

const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 5,
  standardHeaders: "draft-7",
  legacyHeaders: false
});

// Duplicate IMEI detection: raw IMEI is never stored. Only keyed HMACs are saved.
const duplicateRetentionDays = 90;
let duplicateTableReady;

async function ensureDuplicateTable() {
  if (!duplicateTableReady) {
    duplicateTableReady = pool.query(`
      CREATE TABLE IF NOT EXISTS imei_duplicate_observations (
        imei_hash CHAR(64) NOT NULL,
        visitor_hash CHAR(64) NOT NULL,
        first_seen TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        last_seen TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        check_count INTEGER NOT NULL DEFAULT 1 CHECK (check_count > 0),
        PRIMARY KEY (imei_hash, visitor_hash)
      )
    `).then(() => pool.query(`
      CREATE INDEX IF NOT EXISTS idx_imei_duplicate_last_seen
      ON imei_duplicate_observations (last_seen)
    `)).catch((error) => {
      duplicateTableReady = null;
      throw error;
    });
  }
  return duplicateTableReady;
}

function keyedHash(value, purpose) {
  return createHmac("sha256", process.env.IMEI_HASH_SECRET)
    .update(`${purpose}:${value}`)
    .digest("hex");
}

function hasValidImeiChecksum(value) {
  if (!/^\d{15}$/.test(value)) return false;
  let sum = 0;
  for (let i = 0; i < value.length; i++) {
    let digit = Number(value[i]);
    if (i % 2 === 1) {
      digit *= 2;
      if (digit > 9) digit -= 9;
    }
    sum += digit;
  }
  return sum % 10 === 0;
}

const duplicateCheckLimiter = rateLimit({
  windowMs: 60 * 1000,
  limit: 20,
  standardHeaders: "draft-7",
  legacyHeaders: false,
  message: { error: "Too many duplicate checks. Please wait and try again." }
});

function requireSameOrigin(req, res, next) {
  const origin = req.get("origin");
  const expectedOrigin = `${req.protocol}://${req.get("host")}`;

  if (!origin || origin !== expectedOrigin) {
    return res.status(403).json({
      error: "Invalid request origin"
    });
  }

  next();
}

function requireAdmin(req, res, next) {
  if (req.session?.isAdmin !== true) {
    return res.status(401).json({
      error: "Unauthorized"
    });
  }

  next();
}

// Admin Login
// Set ADMIN_PASSWORD in the Render Environment as a secret value.
app.post(
  "/api/admin/login",
  requireSameOrigin,
  loginLimiter,
  (req, res) => {
    try {
      const password = req.body?.password;
      const adminPassword = process.env.ADMIN_PASSWORD;

      if (!adminPassword) {
        console.error("ADMIN_PASSWORD environment variable is not configured");
        return res.status(503).json({ error: "Admin login is not configured" });
      }

      if (typeof password !== "string" || password.length === 0 || password.length > 256) {
        return res.status(401).json({ error: "Invalid login" });
      }

      const submitted = Buffer.from(password, "utf8");
      const expected = Buffer.from(adminPassword, "utf8");

      const valid = submitted.length === expected.length &&
        timingSafeEqual(submitted, expected);

      if (!valid) {
        return res.status(401).json({ error: "Invalid login" });
      }

      req.session.regenerate((err) => {
        if (err) {
          console.error("Admin session regenerate error:", err);
          return res.status(500).json({ error: "Login failed" });
        }

        req.session.isAdmin = true;

        req.session.save((saveErr) => {
          if (saveErr) {
            console.error("Admin session save error:", saveErr);
            return res.status(500).json({ error: "Login failed" });
          }

          return res.json({ ok: true });
        });
      });
    } catch (err) {
      console.error("Admin login error:", err);
      return res.status(500).json({ error: "Login failed" });
    }
  }
);

// Admin Logout
app.post("/api/admin/logout", requireSameOrigin, (req, res) => {
  req.session.destroy(() => {
    res.clearCookie("connect.sid");
    res.json({ ok: true });
  });
});

// Check Admin Session
app.get("/api/admin/me", (req, res) => {
  res.json({
    isAdmin: req.session?.isAdmin === true
  });
});

// Visitor Tracking
// Statistics storage is disabled because site_stats does not exist.
app.post("/api/stats/visit", (_req, res) => {
  res.json({ ok: true });
});

// IMEI24: retrieve the instant-service catalogue only (does not place a paid IMEI job).
// Credentials stay on the server and are never returned to the browser.
const imei24ServicesLimiter = rateLimit({
  windowMs: 60 * 1000,
  limit: 5,
  standardHeaders: "draft-7",
  legacyHeaders: false,
  message: { ok: false, error: "Please wait before refreshing the IMEI24 service list." }
});

app.get("/api/imei24/services", imei24ServicesLimiter, async (_req, res) => {
  const login = process.env.IMEI24_LOGIN;
  const apiKey = process.env.IMEI24_API_KEY;

  if (!login || !apiKey) {
    return res.status(503).json({
      ok: false,
      error: "IMEI24 API credentials are not configured"
    });
  }

  try {
    const url = new URL("https://pro.imei24.com/apii.php");
    url.searchParams.set("login", login);
    url.searchParams.set("apikey", apiKey);
    url.searchParams.set("action", "instantservicelist");

    const response = await fetch(url, {
      method: "GET",
      headers: { "Accept": "application/json" },
      signal: AbortSignal.timeout(15000)
    });

    const raw = await response.text();
    let data;
    try {
      data = JSON.parse(raw);
    } catch {
      console.error("IMEI24 service list returned a non-JSON response", response.status);
      return res.status(502).json({
        ok: false,
        error: "IMEI24 returned an unexpected response"
      });
    }

    if (!response.ok) {
      console.error("IMEI24 service list HTTP error:", response.status);
      return res.status(502).json({
        ok: false,
        error: "IMEI24 service list request failed"
      });
    }

    // Do not log or return the request URL because it contains the API key.
    return res.json({ ok: true, services: data });
  } catch (error) {
    console.error("IMEI24 service list error:", error.name || "RequestError");
    return res.status(502).json({
      ok: false,
      error: "Could not connect to IMEI24. Please try again later."
    });
  }
});

// Health Check
app.get("/api/health", async (_req, res) => {
  try {
    const q = await pool.query(
      "SELECT COUNT(*)::int AS count FROM tac_records"
    );

    res.json({
      ok: true,
      records: q.rows[0].count
    });
  } catch (err) {
    console.error("Health check error:", {
  message: err.message,
  code: err.code,
  detail: err.detail,
  severity: err.severity
});

    res.status(503).json({
      ok: false,
      error: "Database unavailable"
    });
  }
});

// Website Statistics
// Returns TAC count. Other statistics are zero until tracking is configured.
app.get("/api/stats", async (_req, res) => {
  try {
    const records = await pool.query(
      "SELECT COUNT(*)::int AS count FROM tac_records"
    );

    res.json({
      ok: true,
      records: records.rows[0].count,
      totalChecks: 0,
      todayChecks: 0,
      totalVisitors: 0
    });
  } catch (err) {
    console.error("Statistics error:", err);

    res.status(503).json({
      ok: false,
      error: "Statistics unavailable"
    });
  }
});

// TAC Lookup
app.get("/api/tac/:tac", async (req, res) => {
  const tac = req.params.tac;

  if (!/^\d{8}$/.test(tac)) {
    return res.status(400).json({
      found: false,
      error: "TAC must be exactly 8 digits"
    });
  }

  try {
    const q = await pool.query(
      `SELECT tac, brand, model
       FROM tac_records
       WHERE btrim(tac::text) = $1
       LIMIT 1`,
      [tac]
    );

    if (!q.rowCount) {
      return res.json({ found: false });
    }

    const r = q.rows[0];

    res.json({
      found: true,
      record: {
        tac: String(r.tac).trim(),
        brand: r.brand,
        model: r.model
      }
    });
  } catch (err) {
    console.error("TAC lookup error:", err);

    res.status(503).json({
      found: false,
      error: "Database unavailable"
    });
  }
});

// Duplicate IMEI check. The IMEI is received over HTTPS but only its keyed HMAC is stored.
app.post(
  "/api/imei/duplicate-check",
  requireSameOrigin,
  duplicateCheckLimiter,
  async (req, res) => {
    const imei = req.body?.imei;
    const visitorId = req.body?.visitorId;

    if (typeof imei !== "string" || !hasValidImeiChecksum(imei)) {
      return res.status(400).json({ ok: false, error: "A valid 15-digit IMEI is required" });
    }
    if (typeof visitorId !== "string" || !/^[A-Za-z0-9-]{16,80}$/.test(visitorId)) {
      return res.status(400).json({ ok: false, error: "Invalid browser identifier" });
    }
    if (!process.env.IMEI_HASH_SECRET || process.env.IMEI_HASH_SECRET.length < 32) {
      return res.status(503).json({ ok: false, error: "Duplicate checking is not configured" });
    }

    try {
      await ensureDuplicateTable();
      const imeiHash = keyedHash(imei, "imei");
      const visitorHash = keyedHash(visitorId, "visitor");
      const client = await pool.connect();
      let result;

      try {
        await client.query("BEGIN");
        // Serialize checks for the same IMEI so simultaneous first checks are not both marked new.
        await client.query("SELECT pg_advisory_xact_lock(hashtext($1))", [imeiHash]);
        await client.query(
          `DELETE FROM imei_duplicate_observations
           WHERE last_seen < NOW() - ($1::int * INTERVAL '1 day')`,
          [duplicateRetentionDays]
        );

        const before = await client.query(
          `SELECT COUNT(*)::int AS browser_count,
                  BOOL_OR(visitor_hash = $2) AS same_browser_seen
           FROM imei_duplicate_observations
           WHERE imei_hash = $1`,
          [imeiHash, visitorHash]
        );
        const previousBrowsers = Number(before.rows[0].browser_count || 0);
        const sameBrowserBefore = before.rows[0].same_browser_seen === true;

        await client.query(
          `INSERT INTO imei_duplicate_observations
             (imei_hash, visitor_hash, first_seen, last_seen, check_count)
           VALUES ($1, $2, NOW(), NOW(), 1)
           ON CONFLICT (imei_hash, visitor_hash) DO UPDATE SET
             last_seen = NOW(),
             check_count = LEAST(imei_duplicate_observations.check_count + 1, 2147483647)`,
          [imeiHash, visitorHash]
        );

        const totals = await client.query(
          `SELECT COUNT(*)::int AS browser_count,
                  COALESCE(SUM(check_count), 0)::bigint AS total_checks,
                  MIN(first_seen) AS first_seen,
                  MAX(last_seen) AS last_seen
           FROM imei_duplicate_observations
           WHERE imei_hash = $1`,
          [imeiHash]
        );
        await client.query("COMMIT");
        result = {
          ok: true,
          duplicateSeen: previousBrowsers > 0,
          sameBrowserBefore,
          otherBrowserSeen: previousBrowsers - (sameBrowserBefore ? 1 : 0) > 0,
          distinctBrowsers: Number(totals.rows[0].browser_count || 0),
          totalChecks: Number(totals.rows[0].total_checks || 0),
          firstSeen: totals.rows[0].first_seen,
          lastSeen: totals.rows[0].last_seen,
          retentionDays: duplicateRetentionDays
        };
      } catch (error) {
        try { await client.query("ROLLBACK"); } catch {}
        throw error;
      } finally {
        client.release();
      }

      res.json(result);
    } catch (error) {
      console.error("Duplicate IMEI check error:", error.message);
      res.status(503).json({ ok: false, error: "Duplicate check temporarily unavailable" });
    }
  }
);

// CSV Parser
function parseCsv(input) {
  const lines = input
    .replace(/^\uFEFF/, "")
    .split(/\r?\n/)
    .filter(line => line.trim());

  if (!lines.length) {
    throw new Error("CSV file is empty");
  }

  function parseLine(line) {
    const result = [];
    let value = "";
    let quoted = false;

    for (let i = 0; i < line.length; i++) {
      const c = line[i];

      if (c === '"') {
        if (quoted && line[i + 1] === '"') {
          value += '"';
          i++;
        } else {
          quoted = !quoted;
        }
      } else if (c === "," && !quoted) {
        result.push(value.trim());
        value = "";
      } else {
        value += c;
      }
    }

    if (quoted) {
      throw new Error("Invalid CSV quote");
    }

    result.push(value.trim());
    return result;
  }

  const headers = parseLine(lines[0])
    .map(value => value.toLowerCase());

  for (const key of ["tac", "brand", "model"]) {
    if (!headers.includes(key)) {
      throw new Error("CSV header must include tac, brand, model");
    }
  }

  if (new Set(headers).size !== headers.length) {
    throw new Error("Duplicate CSV headers");
  }

  const index = key => headers.indexOf(key);

  if (lines.length - 1 > 10000) {
    throw new Error("Maximum 10000 CSV rows allowed");
  }

  return lines.slice(1).map((line, i) => {
    const row = parseLine(line);

    if (row.length !== headers.length) {
      throw new Error(`Invalid columns at CSV row ${i + 2}`);
    }

    const tac = row[index("tac")] || "";
    const brand = row[index("brand")] || "";
    const model = row[index("model")] || "";

    if (!/^\d{8}$/.test(tac)) {
      throw new Error(`Invalid TAC at CSV row ${i + 2}`);
    }

    if (!brand || !model) {
      throw new Error(`Missing brand or model at CSV row ${i + 2}`);
    }

    return {
      tac,
      brand,
      model,
      device_type: index("device_type") >= 0
        ? row[index("device_type")] || null
        : null,
      source: index("source") >= 0
        ? row[index("source")] || "Imported CSV"
        : "Imported CSV",
      verified: index("verified") >= 0 &&
        ["true", "1", "yes"].includes(
          (row[index("verified")] || "").toLowerCase()
        )
    };
  });
}

// Admin CSV Import
app.post(
  "/api/admin/import-csv",
  requireSameOrigin,
  requireAdmin,
  async (req, res) => {
    if (typeof req.body !== "string" || !req.body.trim()) {
      return res.status(400).json({
        error: "Send CSV body with Content-Type: text/csv"
      });
    }

    let client;

    try {
      const rows = parseCsv(req.body);

      if (!rows.length) {
        return res.status(400).json({
          error: "No valid data rows"
        });
      }

      const seen = new Set();

      for (const row of rows) {
        if (seen.has(row.tac)) {
          return res.status(400).json({
            error: "Duplicate TAC found in CSV"
          });
        }

        seen.add(row.tac);
      }

      client = await pool.connect();
      await client.query("BEGIN");

      let count = 0;

      for (const r of rows) {
        await client.query(
          `INSERT INTO tac_records
           (tac, brand, model, device_type, source, verified, updated_at)
           VALUES ($1, $2, $3, $4, $5, $6, NOW())
           ON CONFLICT (tac) DO UPDATE SET
             brand = EXCLUDED.brand,
             model = EXCLUDED.model,
             device_type = EXCLUDED.device_type,
             source = EXCLUDED.source,
             verified = EXCLUDED.verified,
             updated_at = NOW()`,
          [
            r.tac,
            r.brand,
            r.model,
            r.device_type,
            r.source,
            r.verified
          ]
        );

        count++;
      }

      await client.query("COMMIT");

      res.json({
        ok: true,
        imported: count
      });
    } catch (error) {
      if (client) {
        try {
          await client.query("ROLLBACK");
        } catch {}
      }

      console.error("CSV import failed:", error);

      res.status(500).json({
        error: "CSV import failed. Check CSV format and try again."
      });
    } finally {
      if (client) client.release();
    }
  }
);

// Admin: Search TAC
app.get("/api/admin/tac", requireAdmin, async (req, res) => {
  const q = String(req.query.q || "").trim().slice(0, 50);

  try {
    const result = await pool.query(
      `SELECT tac, brand, model, device_type, source, verified, updated_at
       FROM tac_records
       WHERE tac::text LIKE $1
          OR brand ILIKE $2
          OR model ILIKE $2
       ORDER BY tac
       LIMIT 50`,
      [`%${q}%`, `%${q}%`]
    );

    res.json({
      ok: true,
      records: result.rows
    });
  } catch (err) {
    console.error("Admin TAC search error:", err);
    res.status(500).json({ error: "Database error" });
  }
});

// Admin: Add TAC
app.post(
  "/api/admin/tac",
  requireSameOrigin,
  requireAdmin,
  async (req, res) => {
    const { tac, brand, model, device_type, source } = req.body || {};

    if (
      !/^\d{8}$/.test(String(tac || "")) ||
      !String(brand || "").trim() ||
      !String(model || "").trim()
    ) {
      return res.status(400).json({
        error: "Valid TAC, brand and model required"
      });
    }

    try {
      await pool.query(
        `INSERT INTO tac_records
         (tac, brand, model, device_type, source, verified)
         VALUES ($1, $2, $3, $4, $5, FALSE)`,
        [
          tac,
          brand.trim(),
          model.trim(),
          device_type || null,
          source || "Admin entry"
        ]
      );

      res.json({
        ok: true,
        message: "TAC added"
      });
    } catch (err) {
      if (err.code === "23505") {
        return res.status(409).json({
          error: "TAC already exists"
        });
      }

      console.error("Add TAC error:", err);
      res.status(500).json({ error: "Database error" });
    }
  }
);

// Admin: Update TAC
app.put(
  "/api/admin/tac/:tac",
  requireSameOrigin,
  requireAdmin,
  async (req, res) => {
    const tac = req.params.tac;
    const { brand, model, device_type, source } = req.body || {};

    if (
      !/^\d{8}$/.test(tac) ||
      !String(brand || "").trim() ||
      !String(model || "").trim()
    ) {
      return res.status(400).json({
        error: "Valid TAC, brand and model required"
      });
    }

    try {
      const q = await pool.query(
        `UPDATE tac_records
         SET brand = $2,
             model = $3,
             device_type = $4,
             source = $5,
             updated_at = NOW()
         WHERE btrim(tac::text) = $1`,
        [
          tac,
          brand.trim(),
          model.trim(),
          device_type || null,
          source || "Admin edit"
        ]
      );

      res.json({
        ok: true,
        updated: q.rowCount
      });
    } catch (err) {
      console.error("Update TAC error:", err);
      res.status(500).json({ error: "Database error" });
    }
  }
);

// Admin: Delete TAC
app.delete(
  "/api/admin/tac/:tac",
  requireSameOrigin,
  requireAdmin,
  async (req, res) => {
    const tac = req.params.tac;

    if (!/^\d{8}$/.test(tac)) {
      return res.status(400).json({
        error: "Invalid TAC"
      });
    }

    try {
      const q = await pool.query(
        "DELETE FROM tac_records WHERE btrim(tac::text) = $1",
        [tac]
      );

      res.json({
        ok: true,
        deleted: q.rowCount
      });
    } catch (err) {
      console.error("Delete TAC error:", err);
      res.status(500).json({ error: "Database error" });
    }
  }
);

// Account Lock Types
app.get("/api/account-lock/types", (_req, res) => {
  res.json({
    ok: true,
    brands: [
      { brand: "Apple", lockType: "Activation Lock", status: "not_checked" },
      { brand: "Xiaomi", lockType: "Mi Account Lock", status: "not_checked" },
      { brand: "OPPO", lockType: "OPPO Account Lock", status: "not_checked" },
      { brand: "Vivo", lockType: "Vivo Account Lock", status: "not_checked" },
      { brand: "Huawei", lockType: "Huawei ID Lock", status: "not_checked" },
      { brand: "Realme", lockType: "Realme Account Lock", status: "not_checked" }
    ]
  });
});

// Frontend
app.get("*", (_req, res) => {
  res.sendFile(process.cwd() + "/public/index.html");
});

app.listen(port, () => {
  console.log(`Myanmar Phone Checker API listening on ${port}`);
});
