
import express from "express";
import helmet from "helmet";
import pg from "pg";
import rateLimit from "express-rate-limit";
import session from "express-session";
import connectPgSimple from "connect-pg-simple";
import { timingSafeEqual } from "node:crypto";

const { Pool } = pg;
const app = express();
const port = process.env.PORT || 3000;

// Environment checks
if (!process.env.DATABASE_URL) {
  throw new Error("DATABASE_URL is required");
}

if (!process.env.SESSION_SECRET) {
  throw new Error("SESSION_SECRET is required");
}

// Database connection
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: { rejectUnauthorized: false }
});

pool.on("error", (err) => {
  console.error("Unexpected database error:", err);
});

const PgSession = connectPgSimple(session);

app.set("trust proxy", 1);

// Middleware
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

// API Rate Limit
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

// Security helpers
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
app.post(
  "/api/admin/login",
  requireSameOrigin,
  loginLimiter,
  (req, res) => {
    try {
      const password = req.body?.password;
      const adminPassword = process.env.ADMIN_PASSWORD;

      if (!adminPassword) {
        console.error("ADMIN_PASSWORD is not configured");

        return res.status(503).json({
          error: "Admin login is not configured"
        });
      }

      if (
        typeof password !== "string" ||
        password.length === 0 ||
        password.length > 256
      ) {
        return res.status(401).json({
          error: "Invalid login"
        });
      }

      const submitted = Buffer.from(password, "utf8");
      const expected = Buffer.from(adminPassword, "utf8");

      const valid =
        submitted.length === expected.length &&
        timingSafeEqual(submitted, expected);

      if (!valid) {
        return res.status(401).json({
          error: "Invalid login"
        });
      }

      req.session.regenerate((err) => {
        if (err) {
          console.error("Session regenerate error:", err);

          return res.status(500).json({
            error: "Login failed"
          });
        }

        req.session.isAdmin = true;

        req.session.save((saveErr) => {
          if (saveErr) {
            console.error("Session save error:", saveErr);

            return res.status(500).json({
              error: "Login failed"
            });
          }

          return res.json({ ok: true });
        });
      });
    } catch (err) {
      console.error("Admin login error:", err);

      return res.status(500).json({
        error: "Login failed"
      });
    }
  }
);

// Admin Logout
app.post(
  "/api/admin/logout",
  requireSameOrigin,
  (req, res) => {
    req.session.destroy((err) => {
      if (err) {
        console.error("Logout error:", err);

        return res.status(500).json({
          error: "Logout failed"
        });
      }

      res.clearCookie("connect.sid");

      return res.json({ ok: true });
    });
  }
);

// Check Admin Session
app.get("/api/admin/me", (req, res) => {
  res.json({
    isAdmin: req.session?.isAdmin === true
  });
});

// Visitor Tracking
// Statistics storage is currently disabled.
app.post("/api/stats/visit", (_req, res) => {
  res.json({ ok: true });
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
    console.error("Health check error:", err);

    res.status(503).json({
      ok: false,
      error: "Database unavailable"
    });
  }
});

// Website Statistics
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
// Suggested brand takes priority over original brand.
// Original brand and source remain available.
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
      `SELECT
         tac,
         brand,
         suggested_brand,
         model,
         brand_status,
         source
       FROM tac_records
       WHERE btrim(tac::text) = $1
       LIMIT 1`,
      [tac]
    );

    if (!q.rowCount) {
      return res.json({
        found: false
      });
    }

    const r = q.rows[0];

    const originalBrand = r.brand || null;

    const suggestedBrand =
      typeof r.suggested_brand === "string"
        ? r.suggested_brand.trim() || null
        : null;

    const finalBrand = suggestedBrand || originalBrand;

    return res.json({
      found: true,
      record: {
        tac: String(r.tac).trim(),

        // Main brand used by the lookup
        brand: finalBrand,

        // Original database brand
        originalBrand,

        // Suggested brand from classification
        suggestedBrand,

        // Original model description
        model: r.model || null,

        // Brand review status
        brandStatus: r.brand_status || null,

        // Database source
        source: r.source || null
      }
    });
  } catch (err) {
    console.error("TAC lookup error:", err);

    return res.status(503).json({
      found: false,
      error: "Database unavailable"
    });
  }
});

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
      throw new Error(
        "CSV header must include tac, brand, model"
      );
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
      throw new Error(
        `Invalid columns at CSV row ${i + 2}`
      );
    }

    const tac = row[index("tac")] || "";
    const brand = row[index("brand")] || "";
    const model = row[index("model")] || "";

    if (!/^\d{8}$/.test(tac)) {
      throw new Error(
        `Invalid TAC at CSV row ${i + 2}`
      );
    }

    if (!brand || !model) {
      throw new Error(
        `Missing brand or model at CSV row ${i + 2}`
      );
    }

    return {
      tac,
      brand,
      model,

      device_type:
        index("device_type") >= 0
          ? row[index("device_type")] || null
          : null,

      source:
        index("source") >= 0
          ? row[index("source")] || "Imported CSV"
          : "Imported CSV",

      verified:
        index("verified") >= 0 &&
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
    if (
      typeof req.body !== "string" ||
      !req.body.trim()
    ) {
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
           (
             tac,
             brand,
             model,
             device_type,
             source,
             verified,
             updated_at
           )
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

      return res.json({
        ok: true,
        imported: count
      });
    } catch (error) {
      if (client) {
        try {
          await client.query("ROLLBACK");
        } catch (rollbackError) {
          console.error("CSV rollback error:", rollbackError);
        }
      }

      console.error("CSV import failed:", error);

      return res.status(500).json({
        error: "CSV import failed. Check CSV format and try again."
      });
    } finally {
      if (client) {
        client.release();
      }
    }
  }
);

// Admin: Search TAC
app.get(
  "/api/admin/tac",
  requireAdmin,
  async (req, res) => {
    const q = String(req.query.q || "")
      .trim()
      .slice(0, 50);

    try {
      const result = await pool.query(
        `SELECT
           tac,
           brand,
           suggested_brand,
           brand_status,
           model,
           device_type,
           source,
           verified,
           updated_at
         FROM tac_records
         WHERE tac::text LIKE $1
            OR brand ILIKE $2
            OR suggested_brand ILIKE $2
            OR model ILIKE $2
         ORDER BY tac
         LIMIT 50`,
        [`%${q}%`, `%${q}%`]
      );

      return res.json({
        ok: true,
        records: result.rows
      });
    } catch (err) {
      console.error("Admin TAC search error:", err);

      return res.status(500).json({
        error: "Database error"
      });
    }
  }
);

// Admin: Add TAC
app.post(
  "/api/admin/tac",
  requireSameOrigin,
  requireAdmin,
  async (req, res) => {
    const {
      tac,
      brand,
      model,
      device_type,
      source
    } = req.body || {};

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
         (
           tac,
           brand,
           model,
           device_type,
           source,
           verified
         )
         VALUES ($1, $2, $3, $4, $5, FALSE)`,
        [
          tac,
          brand.trim(),
          model.trim(),
          device_type || null,
          source || "Admin entry"
        ]
      );

      return res.json({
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

      return res.status(500).json({
        error: "Database error"
      });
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

    const {
      brand,
      model,
      device_type,
      source
    } = req.body || {};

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

      return res.json({
        ok: true,
        updated: q.rowCount
      });
    } catch (err) {
      console.error("Update TAC error:", err);

      return res.status(500).json({
        error: "Database error"
      });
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

      return res.json({
        ok: true,
        deleted: q.rowCount
      });
    } catch (err) {
      console.error("Delete TAC error:", err);

      return res.status(500).json({
        error: "Database error"
      });
    }
  }
);

// Account Lock Types
app.get("/api/account-lock/types", (_req, res) => {
  res.json({
    ok: true,
    brands: [
      {
        brand: "Apple",
        lockType: "Activation Lock",
        status: "not_checked"
      },
      {
        brand: "Xiaomi",
        lockType: "Mi Account Lock",
        status: "not_checked"
      },
      {
        brand: "OPPO",
        lockType: "OPPO Account Lock",
        status: "not_checked"
      },
      {
        brand: "Vivo",
        lockType: "Vivo Account Lock",
        status: "not_checked"
      },
      {
        brand: "Huawei",
        lockType: "Huawei ID Lock",
        status: "not_checked"
      },
      {
        brand: "Realme",
        lockType: "Realme Account Lock",
        status: "not_checked"
      }
    ]
  });
});

// Frontend fallback
app.get("*", (_req, res) => {
  res.sendFile(
    process.cwd() + "/public/index.html"
  );
});

// Start Server
app.listen(port, () => {
  console.log(
    `Myanmar Phone Checker API listening on ${port}`
  );
});
