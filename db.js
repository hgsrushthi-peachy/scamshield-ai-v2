const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

const DB_DIR = path.join(__dirname, "data");
const DB_PATH = path.join(DB_DIR, "scamshield-db.json");

function ensureDb() {
  if (!fs.existsSync(DB_DIR)) {
    fs.mkdirSync(DB_DIR, { recursive: true });
  }
  if (!fs.existsSync(DB_PATH)) {
    const initial = {
      users: [],
      sessions: [],
      scans: [],
      user_settings: [],
    };
    fs.writeFileSync(DB_PATH, JSON.stringify(initial, null, 2), "utf8");
  }
}

function loadDb() {
  ensureDb();
  try {
    const parsed = JSON.parse(fs.readFileSync(DB_PATH, "utf8"));
    return {
      users: Array.isArray(parsed.users) ? parsed.users : [],
      sessions: Array.isArray(parsed.sessions) ? parsed.sessions : [],
      scans: Array.isArray(parsed.scans) ? parsed.scans : [],
      user_settings: Array.isArray(parsed.user_settings) ? parsed.user_settings : [],
    };
  } catch {
    return { users: [], sessions: [], scans: [], user_settings: [] };
  }
}

function saveDb(db) {
  ensureDb();
  fs.writeFileSync(DB_PATH, JSON.stringify(db, null, 2), "utf8");
}

function hashPassword(password, salt) {
  const usedSalt = salt || crypto.randomBytes(16).toString("hex");
  const derived = crypto.scryptSync(String(password), usedSalt, 64).toString("hex");
  return { salt: usedSalt, passwordHash: derived };
}

function verifyPassword(password, salt, expectedHash) {
  const { passwordHash } = hashPassword(password, salt);
  const a = Buffer.from(passwordHash, "hex");
  const b = Buffer.from(expectedHash, "hex");
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

// Enforce Row Level Security (RLS) on every user-owned table operation
function assertRlsOwner(authContext, rowUserId) {
  if (!authContext || !authContext.userId) {
    const err = new Error("Unauthorized");
    err.statusCode = 401;
    throw err;
  }
  if (rowUserId !== authContext.userId) {
    const err = new Error("Forbidden by Row Level Security (RLS) policy");
    err.statusCode = 403;
    throw err;
  }
}

const rls = {
  // Users table (RLS: only own user row)
  findUserByEmail(email) {
    const db = loadDb();
    const clean = String(email || "").trim().toLowerCase();
    return db.users.find((u) => u.email === clean) || null;
  },

  createUser({ name, email, phone = "", password, provider = "email", emailVerified = true }) {
    const db = loadDb();
    const cleanEmail = String(email || "").trim().toLowerCase();
    if (db.users.some((u) => u.email === cleanEmail)) {
      return { error: "DUPLICATE_EMAIL" };
    }
    const { salt, passwordHash } = password
      ? hashPassword(password)
      : { salt: "", passwordHash: "" };
    const user = {
      id: `usr_${crypto.randomUUID()}`,
      name: String(name || "").trim(),
      email: cleanEmail,
      phone: String(phone || "").trim(),
      provider,
      emailVerified: Boolean(emailVerified),
      salt,
      passwordHash,
      createdAt: new Date().toISOString(),
    };
    db.users.push(user);
    db.user_settings.push({
      user_id: user.id,
      theme: "dark",
      language: "en",
      auto_speak: false,
      updated_at: new Date().toISOString(),
    });
    saveDb(db);
    return { user };
  },

  markEmailVerified(email) {
    const db = loadDb();
    const clean = String(email || "").trim().toLowerCase();
    const user = db.users.find((u) => u.email === clean);
    if (!user) return null;
    user.emailVerified = true;
    saveDb(db);
    return user;
  },

  getOwnProfile(authContext) {
    assertRlsOwner(authContext, authContext && authContext.userId);
    const db = loadDb();
    const user = db.users.find((u) => u.id === authContext.userId);
    if (!user) return null;
    return {
      id: user.id,
      name: user.name,
      email: user.email,
      provider: user.provider,
      emailVerified: user.emailVerified,
      createdAt: user.createdAt,
    };
  },

  deleteOwnAccount(authContext) {
    assertRlsOwner(authContext, authContext && authContext.userId);
    const db = loadDb();
    db.users = db.users.filter((u) => u.id !== authContext.userId);
    db.sessions = db.sessions.filter((s) => s.user_id !== authContext.userId);
    db.scans = db.scans.filter((sc) => sc.user_id !== authContext.userId);
    db.user_settings = db.user_settings.filter((st) => st.user_id !== authContext.userId);
    saveDb(db);
  },

  // Sessions table
  createSession(userId, ttlMs = 1000 * 60 * 60 * 24 * 7) {
    const db = loadDb();
    const token = crypto.randomBytes(32).toString("hex");
    const tokenHash = crypto.createHash("sha256").update(token).digest("hex");
    const session = {
      id: `sess_${crypto.randomUUID()}`,
      user_id: userId,
      token_hash: tokenHash,
      expires_at: Date.now() + ttlMs,
      created_at: new Date().toISOString(),
    };
    db.sessions = db.sessions.filter((s) => s.expires_at > Date.now());
    db.sessions.push(session);
    saveDb(db);
    return { token, expiresAt: session.expires_at };
  },

  validateToken(rawToken) {
    if (!rawToken) return null;
    const tokenHash = crypto.createHash("sha256").update(String(rawToken)).digest("hex");
    const db = loadDb();
    const sess = db.sessions.find((s) => s.token_hash === tokenHash);
    if (!sess || sess.expires_at <= Date.now()) {
      if (sess) {
        db.sessions = db.sessions.filter((s) => s.id !== sess.id);
        saveDb(db);
      }
      return null;
    }
    const user = db.users.find((u) => u.id === sess.user_id);
    if (!user) return null;
    return {
      userId: user.id,
      name: user.name,
      email: user.email,
      phone: user.phone || "",
      provider: user.provider,
      emailVerified: user.emailVerified,
      createdAt: user.createdAt,
      sessionId: sess.id,
      expiresAt: sess.expires_at,
    };
  },

  revokeToken(rawToken) {
    if (!rawToken) return;
    const tokenHash = crypto.createHash("sha256").update(String(rawToken)).digest("hex");
    const db = loadDb();
    db.sessions = db.sessions.filter((s) => s.token_hash !== tokenHash);
    saveDb(db);
  },

  // Scans table (RLS: user_id === authContext.userId)
  listOwnScans(authContext) {
    assertRlsOwner(authContext, authContext && authContext.userId);
    const db = loadDb();
    return db.scans
      .filter((row) => row.user_id === authContext.userId)
      .sort((a, b) => (b.createdAtIso || "").localeCompare(a.createdAtIso || ""));
  },

  getOwnScanById(authContext, scanId) {
    assertRlsOwner(authContext, authContext && authContext.userId);
    const db = loadDb();
    const row = db.scans.find((s) => s.id === scanId);
    if (!row) return null;
    assertRlsOwner(authContext, row.user_id);
    return row;
  },

  insertOwnScan(authContext, scanPayload) {
    assertRlsOwner(authContext, authContext && authContext.userId);
    const db = loadDb();
    const row = {
      ...scanPayload,
      user_id: authContext.userId,
    };
    db.scans.unshift(row);
    saveDb(db);
    return row;
  },

  updateOwnScanTranslation(authContext, scanId, lang, translatedFields) {
    assertRlsOwner(authContext, authContext && authContext.userId);
    const db = loadDb();
    const row = db.scans.find((s) => s.id === scanId);
    if (!row) return null;
    assertRlsOwner(authContext, row.user_id);
    row.translations = { ...(row.translations || {}), [lang]: translatedFields };
    saveDb(db);
    return row;
  },

  deleteOwnScan(authContext, scanId) {
    assertRlsOwner(authContext, authContext && authContext.userId);
    const db = loadDb();
    const row = db.scans.find((s) => s.id === scanId);
    if (!row) return false;
    assertRlsOwner(authContext, row.user_id);
    db.scans = db.scans.filter((s) => s.id !== scanId);
    saveDb(db);
    return true;
  },

  clearOwnScans(authContext) {
    assertRlsOwner(authContext, authContext && authContext.userId);
    const db = loadDb();
    db.scans = db.scans.filter((s) => s.user_id !== authContext.userId);
    saveDb(db);
  },

  // User Settings table (RLS: user_id === authContext.userId)
  getOwnSettings(authContext) {
    assertRlsOwner(authContext, authContext && authContext.userId);
    const db = loadDb();
    let row = db.user_settings.find((s) => s.user_id === authContext.userId);
    if (!row) {
      row = {
        user_id: authContext.userId,
        theme: "dark",
        language: "en",
        auto_speak: false,
        updated_at: new Date().toISOString(),
      };
      db.user_settings.push(row);
      saveDb(db);
    }
    return row;
  },

  updateOwnSettings(authContext, patch) {
    assertRlsOwner(authContext, authContext && authContext.userId);
    const db = loadDb();
    let row = db.user_settings.find((s) => s.user_id === authContext.userId);
    if (!row) {
      row = { user_id: authContext.userId, theme: "dark", language: "en", auto_speak: false };
      db.user_settings.push(row);
    }
    if (patch.theme === "dark" || patch.theme === "light") row.theme = patch.theme;
    if (patch.language === "en" || patch.language === "hi" || patch.language === "kn") {
      row.language = patch.language;
    }
    if (typeof patch.auto_speak === "boolean") row.auto_speak = patch.auto_speak;
    row.updated_at = new Date().toISOString();
    saveDb(db);
    return row;
  },
};

module.exports = {
  hashPassword,
  verifyPassword,
  rls,
};
