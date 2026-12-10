(() => {
  const TOKEN_KEY = "scamshield_token";
  const USER_KEY = "scamshield_user";
  const THEME_KEY = "scamshield_theme_v3";
  const LANG_KEY = "scamshield_lang";
  const AUTOSPEAK_KEY = "scamshield_autospeak";

  let activePageKey = "dashboard";
  let currentUser = null;
  let currentToken = null;
  let authChannel = null;
  const langListeners = [];

  try {
    if ("BroadcastChannel" in window) {
      authChannel = new window.BroadcastChannel("scamshield_auth_channel");
    }
  } catch {
    // ignore if unsupported
  }

  function safeGet(key, fallback) {
    try {
      const raw = window.localStorage.getItem(key);
      return raw ? JSON.parse(raw) : fallback;
    } catch {
      return fallback;
    }
  }

  function safeSet(key, val) {
    try {
      window.localStorage.setItem(key, JSON.stringify(val));
      return true;
    } catch {
      return false;
    }
  }

  function getLanguage() {
    try {
      const saved = window.localStorage.getItem(LANG_KEY);
      if (saved === "en" || saved === "hi" || saved === "kn") return saved;
    } catch {
      // ignore
    }
    return "en";
  }

  function getStrings() {
    const dict = window.ScamShieldI18n || {};
    const lang = getLanguage();
    return dict[lang] || dict.en || {};
  }

  function setLanguage(lang) {
    const valid = lang === "hi" || lang === "kn" ? lang : "en";
    try {
      window.localStorage.setItem(LANG_KEY, valid);
    } catch {
      // ignore
    }
    document.documentElement.setAttribute("lang", valid);
    renderNavbar(activePageKey);
    renderFooter();
    langListeners.forEach((fn) => {
      try {
        fn(valid, getStrings());
      } catch {
        // ignore listener error
      }
    });
  }

  function onLanguageChange(fn) {
    if (typeof fn === "function") {
      langListeners.push(fn);
    }
  }

  function getToken() {
    if (currentToken) return currentToken;
    try {
      return window.localStorage.getItem(TOKEN_KEY) || "";
    } catch {
      return "";
    }
  }

  function getSessionUser() {
    return currentUser || safeGet(USER_KEY, null);
  }

  function setAuthState(token, user) {
    currentToken = token || "";
    currentUser = user || null;
    try {
      if (token) window.localStorage.setItem(TOKEN_KEY, token);
      else window.localStorage.removeItem(TOKEN_KEY);

      if (user) window.localStorage.setItem(USER_KEY, JSON.stringify(user));
      else window.localStorage.removeItem(USER_KEY);
    } catch {
      // ignore
    }
    if (authChannel) {
      authChannel.postMessage({ type: token ? "LOGIN" : "LOGOUT" });
    }
  }

  async function clearAllLocalData() {
    currentToken = "";
    currentUser = null;
    const preservedLang = getLanguage();
    const preservedTheme = document.documentElement.getAttribute("data-theme") || "dark";
    try {
      window.localStorage.clear();
      window.localStorage.setItem(LANG_KEY, preservedLang);
      window.localStorage.setItem(THEME_KEY, preservedTheme);
    } catch {
      // ignore
    }
    try {
      window.sessionStorage.clear();
    } catch {
      // ignore
    }
    try {
      if ("caches" in window) {
        const keys = await window.caches.keys();
        await Promise.all(keys.map((k) => window.caches.delete(k)));
      }
    } catch {
      // ignore
    }
  }

  function showAuthSpinner() {
    if (document.getElementById("authGateSpinner")) return;
    const t = getStrings();
    const overlay = document.createElement("div");
    overlay.id = "authGateSpinner";
    overlay.className = "auth-gate-overlay";
    overlay.setAttribute("role", "status");
    overlay.setAttribute("aria-live", "polite");
    overlay.innerHTML = `
      <div>
        <div class="auth-spinner" aria-hidden="true"></div>
        <div style="font-weight:700;color:var(--text-main);font-size:0.98rem;">
          ${(t.errors && t.errors.verifyingSession) || "Verifying session..."}
        </div>
      </div>
    `;
    document.body.appendChild(overlay);
  }

  function hideAuthSpinner() {
    const el = document.getElementById("authGateSpinner");
    if (el) el.remove();
  }

  async function authFetch(url, options = {}) {
    const headers = new Headers(options.headers || {});
    const token = getToken();
    if (token) {
      headers.set("Authorization", `Bearer ${token}`);
    }
    const res = await fetch(url, {
      ...options,
      headers,
      credentials: "same-origin",
    });
    if (res.status === 401 && !url.startsWith("/api/auth/login") && !url.startsWith("/api/auth/session")) {
      await handleForcedLogout();
      throw new Error(getStrings().errors.unauthorized);
    }
    return res;
  }

  async function verifySessionWithServer() {
    const token = getToken();
    try {
      const headers = {};
      if (token) headers["Authorization"] = `Bearer ${token}`;
      const res = await fetch("/api/auth/session", {
        method: "GET",
        headers,
        credentials: "same-origin",
        cache: "no-store",
      });
      if (!res.ok) {
        return null;
      }
      const data = await res.json();
      if (data && data.authenticated && data.user) {
        currentUser = data.user;
        safeSet(USER_KEY, data.user);
        if (data.settings) {
          try {
            window.localStorage.setItem(AUTOSPEAK_KEY, String(Boolean(data.settings.auto_speak)));
          } catch {
            // ignore
          }
        }
        return data;
      }
      return null;
    } catch {
      return null;
    }
  }

  async function handleForcedLogout(redirectPath = "/auth.html") {
    await clearAllLocalData();
    if (authChannel) {
      authChannel.postMessage({ type: "LOGOUT" });
    }
    window.location.replace(redirectPath);
  }

  function attachRealtimeAuthListeners(isProtectedPage) {
    if (authChannel) {
      authChannel.onmessage = async (ev) => {
        if (ev && ev.data && ev.data.type === "LOGOUT" && isProtectedPage) {
          await clearAllLocalData();
          window.location.replace("/auth.html");
        }
      };
    }

    window.addEventListener("storage", async (ev) => {
      if (isProtectedPage && ev.key === TOKEN_KEY && !ev.newValue) {
        await clearAllLocalData();
        window.location.replace("/auth.html");
      }
    });

    window.addEventListener("pageshow", async (ev) => {
      if (!isProtectedPage) return;
      if (ev.persisted || !getToken()) {
        showAuthSpinner();
        const valid = await verifySessionWithServer();
        if (!valid) {
          await handleForcedLogout("/auth.html");
        } else {
          hideAuthSpinner();
        }
      }
    });

    window.addEventListener("focus", async () => {
      if (!isProtectedPage) return;
      const valid = await verifySessionWithServer();
      if (!valid) {
        await handleForcedLogout("/auth.html");
      }
    });
  }

  async function requireProtectedPage(activeNavKey) {
    initTheme();
    showAuthSpinner();
    attachRealtimeAuthListeners(true);

    const sessionData = await verifySessionWithServer();
    if (!sessionData) {
      const target = window.location.pathname + window.location.search;
      await clearAllLocalData();
      window.location.replace(`/auth.html?next=${encodeURIComponent(target)}`);
      return null;
    }

    renderNavbar(activeNavKey);
    renderFooter();
    document.body.classList.add("auth-ready");
    hideAuthSpinner();
    return sessionData;
  }

  async function initAuthPage() {
    initTheme();
    showAuthSpinner();
    attachRealtimeAuthListeners(false);

    const sessionData = await verifySessionWithServer();
    if (sessionData) {
      const nextParam = new URLSearchParams(window.location.search).get("next");
      const safeNext =
        nextParam && nextParam.startsWith("/") && !nextParam.startsWith("//")
          ? nextParam
          : "/dashboard";
      window.location.replace(safeNext);
      return false;
    }

    renderNavbar("auth");
    renderFooter();
    hideAuthSpinner();
    return true;
  }

  async function signup(name, email, password, phone = "") {
    const t = getStrings();
    const res = await fetch("/api/auth/signup", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      credentials: "same-origin",
      body: JSON.stringify({ name, email, phone, password }),
    });
    const payload = await res.json();
    if (!res.ok) {
      let msg = payload.error || t.errors.invalidSignup;
      if (payload.code === "SHORT_PASSWORD") msg = t.errors.shortPassword;
      if (payload.code === "DUPLICATE_EMAIL") msg = t.errors.duplicateEmail;
      if (payload.code === "INVALID_INPUT") msg = t.errors.invalidSignup;
      return { ok: false, code: payload.code, error: msg };
    }
    setAuthState(payload.token, payload.user);
    return { ok: true, message: t.errors.signupSuccess, user: payload.user };
  }

  async function login(email, password) {
    const t = getStrings();
    const res = await fetch("/api/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      credentials: "same-origin",
      body: JSON.stringify({ email, password }),
    });
    const payload = await res.json();
    if (!res.ok) {
      let msg = payload.error || t.errors.wrongCredentials;
      if (payload.code === "UNREGISTERED_EMAIL") msg = t.errors.unregisteredEmail;
      if (payload.code === "UNVERIFIED_EMAIL") msg = t.errors.unverifiedEmail;
      if (payload.code === "WRONG_PASSWORD") msg = t.errors.wrongCredentials;
      return { ok: false, code: payload.code, error: msg };
    }
    setAuthState(payload.token, payload.user);
    return { ok: true, message: t.errors.loginSuccess, user: payload.user };
  }

  async function verifyEmail(email) {
    const res = await fetch("/api/auth/verify-email", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email }),
    });
    return { ok: res.ok, ...(await res.json()) };
  }

  async function loginWithGoogle({ cancelled = false, name = "Google User", email = "google.user@gmail.com" } = {}) {
    const t = getStrings();
    const res = await fetch("/api/auth/google", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      credentials: "same-origin",
      body: JSON.stringify({ cancelled, name, email }),
    });
    const payload = await res.json();
    if (!res.ok) {
      return {
        ok: false,
        code: payload.code,
        error: payload.code === "GOOGLE_CANCELLED" ? t.errors.googleCancelled : payload.error,
      };
    }
    setAuthState(payload.token, payload.user);
    return { ok: true, message: t.errors.googleSuccess, user: payload.user };
  }

  async function logout() {
    try {
      await fetch("/api/auth/logout", {
        method: "POST",
        headers: getToken() ? { Authorization: `Bearer ${getToken()}` } : {},
        credentials: "same-origin",
      });
    } catch {
      // ignore
    }
    await handleForcedLogout("/auth.html");
  }

  async function deleteAccount() {
    const res = await authFetch("/api/auth/account", { method: "DELETE" });
    if (res.ok) {
      await handleForcedLogout("/auth.html");
    }
  }

  // Server RLS History & Settings helpers
  async function fetchHistory() {
    const res = await authFetch("/api/history", { cache: "no-store" });
    if (!res.ok) return [];
    const data = await res.json();
    return Array.isArray(data.items) ? data.items : [];
  }

  async function fetchScanById(id) {
    if (id) {
      const res = await authFetch(`/api/history/${encodeURIComponent(id)}`, { cache: "no-store" });
      if (res.ok) return await res.json();
    }
    const list = await fetchHistory();
    return list[0] || null;
  }

  async function deleteScanById(id) {
    const res = await authFetch(`/api/history/${encodeURIComponent(id)}`, { method: "DELETE" });
    return res.ok;
  }

  async function clearHistory() {
    const res = await authFetch("/api/history", { method: "DELETE" });
    return res.ok;
  }

  async function fetchSettings() {
    const res = await authFetch("/api/settings", { cache: "no-store" });
    if (!res.ok) return null;
    return await res.json();
  }

  async function updateSettings(patch) {
    const res = await authFetch("/api/settings", {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(patch),
    });
    if (!res.ok) return null;
    const data = await res.json();
    if (typeof data.auto_speak === "boolean") {
      try {
        window.localStorage.setItem(AUTOSPEAK_KEY, String(data.auto_speak));
      } catch {
        // ignore
      }
    }
    return data;
  }

  function riskLevelFromResult(item) {
    const score = Number(item && item.risk_score);
    const cat = String((item && item.category) || "").toLowerCase();
    if (cat === "safe" || score < 35) return "safe";
    if (cat === "suspicious" || (cat === "spam" && score < 70) || score < 70) return "suspicious";
    return "scam";
  }

  function getLocalizedChannel(rawChannel) {
    const t = getStrings();
    const map = {
      email: "email",
      phone: "phone",
      message: "message",
      "upi id": "upi",
      upi: "upi",
      qr: "qr",
      link: "link",
      photo: "photo",
      screenshot: "screenshot",
      document: "document",
    };
    const id = map[String(rawChannel || "").trim().toLowerCase()];
    if (id && t.channels && t.channels[id]) {
      return t.channels[id].label;
    }
    return rawChannel;
  }

  function formatDate(item) {
    const lang = getLanguage();
    const locale = lang === "hi" ? "hi-IN" : lang === "kn" ? "kn-IN" : "en-IN";
    if (item && item.createdAtIso) {
      try {
        return new Date(item.createdAtIso).toLocaleString(locale, {
          year: "numeric",
          month: "short",
          day: "numeric",
          hour: "2-digit",
          minute: "2-digit",
        });
      } catch {
        // fallback below
      }
    }
    return (item && item.createdAt) || "";
  }

  function initTheme() {
    let theme = "dark";
    try {
      const saved = window.localStorage.getItem(THEME_KEY);
      if (saved === "dark" || saved === "light") theme = saved;
    } catch {
      // ignore
    }
    document.documentElement.setAttribute("data-theme", theme);
    document.documentElement.setAttribute("lang", getLanguage());
    return theme;
  }

  function toggleTheme() {
    const cur = document.documentElement.getAttribute("data-theme") === "dark" ? "dark" : "light";
    const next = cur === "dark" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", next);
    try {
      window.localStorage.setItem(THEME_KEY, next);
    } catch {
      // ignore
    }
    return next;
  }

  function ensureCyberBackground() {
    if (document.getElementById("cyberBgLayer")) return;
    const div = document.createElement("div");
    div.id = "cyberBgLayer";
    div.className = "cyber-bg";
    div.setAttribute("aria-hidden", "true");
    div.innerHTML = `
      <svg viewBox="0 0 1440 900" preserveAspectRatio="none">
        <defs>
          <linearGradient id="waveGlow" x1="0%" y1="0%" x2="100%" y2="0%">
            <stop offset="0%" stop-color="#06b6d4" stop-opacity="0.1"/>
            <stop offset="50%" stop-color="#22d3ee" stop-opacity="0.55"/>
            <stop offset="100%" stop-color="#06b6d4" stop-opacity="0.1"/>
          </linearGradient>
        </defs>
        <g stroke="var(--circuit-color)" stroke-width="1.5" fill="none">
          <path d="M0,260 H70 L105,295 V430 L145,470"/>
          <path d="M0,340 H45 L80,375 V560 L40,600 H0"/>
          <path d="M0,520 H58 L95,557 V700"/>
          <circle cx="145" cy="470" r="4" fill="var(--circuit-color)"/>
          <circle cx="95" cy="700" r="4" fill="var(--circuit-color)"/>
        </g>
        <g stroke="var(--circuit-color)" stroke-width="1.5" fill="none">
          <path d="M1440,220 H1365 L1320,265 V440 L1280,480"/>
          <path d="M1440,420 H1390 L1348,462 V640 L1385,677 H1440"/>
          <circle cx="1280" cy="480" r="4" fill="var(--circuit-color)"/>
        </g>
        <path d="M0,840 C320,760 620,900 960,825 C1190,775 1330,805 1440,850" fill="none" stroke="url(#waveGlow)" stroke-width="2.5"/>
        <path d="M0,875 C380,820 760,920 1120,835 C1280,795 1370,830 1440,870" fill="none" stroke="var(--wave-color)" stroke-width="1.6"/>
      </svg>
    `;
    document.body.insertBefore(div, document.body.firstChild);
  }

  function renderCyberHero(hostId) {
    const host = document.getElementById(hostId);
    if (!host) return;
    const t = getStrings();
    host.innerHTML = `
      <section class="cyber-hero" aria-label="${t.brand}">
        <div>
          <h1 class="cyber-hero-title">
            ${t.brandPrefix || "ScamShield"} <span class="brand-ai-accent">${t.brandSuffix || "AI"}</span>
          </h1>
          <p class="cyber-hero-tagline">${t.tagline}</p>
          <div class="cyber-accent-bar" aria-hidden="true"></div>
          <p class="cyber-hero-sub">${t.heroSub}</p>
        </div>

        <div class="cyber-visual" aria-hidden="true">
          <svg viewBox="0 0 420 270" fill="none">
            <defs>
              <radialGradient id="globeGlow" cx="50%" cy="45%" r="48%">
                <stop offset="0%" stop-color="#22d3ee" stop-opacity="0.32"/>
                <stop offset="100%" stop-color="#04121e" stop-opacity="0"/>
              </radialGradient>
              <linearGradient id="laptopGrad" x1="0" y1="0" x2="0" y2="1">
                <stop offset="0%" stop-color="#132d46"/>
                <stop offset="100%" stop-color="#061421"/>
              </linearGradient>
            </defs>
            <circle cx="220" cy="128" r="106" fill="url(#globeGlow)"/>
            <circle cx="220" cy="122" r="88" stroke="#22d3ee" stroke-opacity="0.24" stroke-width="1.2" stroke-dasharray="4 4"/>
            <ellipse cx="220" cy="122" rx="88" ry="34" stroke="#22d3ee" stroke-opacity="0.18" stroke-width="1"/>
            <ellipse cx="220" cy="122" rx="44" ry="88" stroke="#22d3ee" stroke-opacity="0.18" stroke-width="1"/>
            <path d="M168 188 C168 135 186 98 220 98 C254 98 272 135 272 188 Z" fill="#071a2b" stroke="#22d3ee" stroke-opacity="0.55" stroke-width="1.8"/>
            <path d="M220 62 C192 62 178 88 182 120 C190 138 205 144 220 144 C235 144 250 138 258 120 C262 88 248 62 220 62 Z" fill="#030d16" stroke="#22d3ee" stroke-opacity="0.7" stroke-width="1.8"/>
            <path d="M196 92 C204 76 236 76 244 92 C248 112 238 134 220 134 C202 134 192 112 196 92 Z" fill="#020810"/>
            <rect x="132" y="156" width="176" height="96" rx="10" fill="url(#laptopGrad)" stroke="#22d3ee" stroke-opacity="0.65" stroke-width="1.8"/>
            <path d="M108 252 H332 L318 262 H122 Z" fill="#0d263b" stroke="#22d3ee" stroke-opacity="0.45" stroke-width="1.2"/>
            <path d="M220 176 L196 186 V204 C196 220 206 232 220 237 C234 232 244 220 244 204 V186 L220 176 Z" fill="rgba(20,216,236,0.14)" stroke="#38f2ff" stroke-width="2.2"/>
            <path d="M210 205 L217 212 L231 198" stroke="#38f2ff" stroke-width="2.8" stroke-linecap="round" stroke-linejoin="round"/>
            <rect x="64" y="64" width="52" height="52" rx="12" fill="rgba(6,24,40,0.85)" stroke="#22d3ee" stroke-opacity="0.6" stroke-width="1.4"/>
            <path d="M90 77 L105 103 H75 Z" stroke="#38f2ff" stroke-width="2" stroke-linejoin="round"/>
            <line x1="90" y1="86" x2="90" y2="94" stroke="#38f2ff" stroke-width="2" stroke-linecap="round"/>
            <circle cx="90" cy="99" r="1.4" fill="#38f2ff"/>
            <rect x="34" y="148" width="46" height="46" rx="11" fill="rgba(6,24,40,0.85)" stroke="#22d3ee" stroke-opacity="0.5" stroke-width="1.4"/>
            <rect x="44" y="162" width="26" height="18" rx="3" stroke="#38f2ff" stroke-width="1.8"/>
            <path d="M45 164 L57 173 L69 164" stroke="#38f2ff" stroke-width="1.8"/>
            <rect x="322" y="56" width="52" height="52" rx="12" fill="rgba(6,24,40,0.85)" stroke="#22d3ee" stroke-opacity="0.6" stroke-width="1.4"/>
            <path d="M352 70 V90 C352 96 346 100 341 98 C336 96 336 89 341 87" stroke="#38f2ff" stroke-width="2.2" stroke-linecap="round"/>
            <rect x="334" y="146" width="48" height="48" rx="11" fill="rgba(6,24,40,0.85)" stroke="#22d3ee" stroke-opacity="0.55" stroke-width="1.4"/>
            <circle cx="358" cy="164" r="7" stroke="#38f2ff" stroke-width="1.8"/>
            <path d="M346 184 C346 177 351 174 358 174 C365 174 370 177 370 184" stroke="#38f2ff" stroke-width="1.8" stroke-linecap="round"/>
          </svg>
        </div>
      </section>
    `;
  }

  function renderNavbar(activeKey) {
    ensureCyberBackground();
    activePageKey = activeKey || activePageKey;
    const host = document.getElementById("navbarHost");
    if (!host) return;
    const user = getSessionUser();
    const isAuthenticated = Boolean(user && getToken());
    const isDark = document.documentElement.getAttribute("data-theme") === "dark";
    const lang = getLanguage();
    const t = getStrings();

    const protectedLinks = [
      { key: "dashboard", href: "/dashboard", label: t.nav.dashboard },
      { key: "scanner", href: "/scanner", label: t.nav.scanner },
      { key: "result", href: "/result", label: t.nav.result },
      { key: "learn", href: "/learn-hub", label: t.nav.learn },
      { key: "history", href: "/history", label: t.nav.history },
    ];

    host.innerHTML = `
      <header class="navbar">
        <div class="navbar-inner">
          <a href="${isAuthenticated ? "/dashboard" : "/auth.html"}" class="brand">
            <svg viewBox="0 0 36 36" fill="none" class="brand-shield-svg" aria-hidden="true">
              <path d="M18 3L5 8.5V17C5 25.5 10.5 31.8 18 34C25.5 31.8 31 25.5 31 17V8.5L18 3Z" stroke="currentColor" stroke-width="2.2" fill="rgba(20,216,236,0.12)"/>
              <path d="M18 6.5L8.5 10.5V16.8C8.5 23.2 12.6 28 18 29.8C23.4 28 27.5 23.2 27.5 16.8V10.5L18 6.5Z" stroke="currentColor" stroke-width="1.3" opacity="0.7"/>
              <path d="M13 18.2L16.4 21.6L23.5 14.5" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"/>
            </svg>
            <span>${t.brandPrefix || "ScamShield"} <span class="brand-ai-accent">${t.brandSuffix || "AI"}</span></span>
          </a>

          ${
            isAuthenticated
              ? `<nav class="nav-links" aria-label="Main navigation">
                  ${protectedLinks
                    .map(
                      (l) =>
                        `<a href="${l.href}" class="nav-link ${
                          activePageKey === l.key ? "active" : ""
                        }">${l.label}</a>`
                    )
                    .join("")}
                </nav>`
              : ""
          }

          <div class="nav-actions">
            <div class="lang-switcher" role="group" aria-label="Language switcher">
              <button type="button" class="lang-btn ${lang === "en" ? "active" : ""}" data-lang="en">English</button>
              <button type="button" class="lang-btn ${lang === "hi" ? "active" : ""}" data-lang="hi">हिन्दी</button>
              <button type="button" class="lang-btn ${lang === "kn" ? "active" : ""}" data-lang="kn">ಕನ್ನಡ</button>
            </div>

            ${
              isAuthenticated
                ? `<span class="user-pill" id="navUserName"></span>
                   <a href="/settings" id="navSettingsGear" class="btn btn-outline settings-gear-btn ${
                     activePageKey === "settings" ? "active" : ""
                   }" title="${t.nav.settings}" aria-label="${t.nav.settings}">
                     <svg viewBox="0 0 24 24" width="17" height="17" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                       <circle cx="12" cy="12" r="3"/>
                       <path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 0 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"/>
                     </svg>
                   </a>
                   <button type="button" id="navLogoutBtn" class="btn btn-outline btn-sm">${t.nav.logout}</button>`
                : ""
            }

            <button type="button" id="navThemeBtn" class="btn btn-outline btn-sm">
              ${isDark ? t.nav.lightMode : t.nav.darkMode}
            </button>
          </div>
        </div>
      </header>
    `;

    host.querySelectorAll("[data-lang]").forEach((btn) => {
      btn.addEventListener("click", () => {
        setLanguage(btn.getAttribute("data-lang"));
      });
    });

    const nameEl = document.getElementById("navUserName");
    if (nameEl && isAuthenticated) {
      nameEl.textContent = user.name;
    }

    const logoutBtn = document.getElementById("navLogoutBtn");
    if (logoutBtn) {
      logoutBtn.addEventListener("click", () => {
        logout();
      });
    }

    const themeBtn = document.getElementById("navThemeBtn");
    if (themeBtn) {
      themeBtn.addEventListener("click", () => {
        const next = toggleTheme();
        const latestStrings = getStrings();
        themeBtn.textContent =
          next === "dark" ? latestStrings.nav.lightMode : latestStrings.nav.darkMode;
      });
    }
  }

  function renderFooter() {
    const host = document.getElementById("footerHost");
    if (!host) return;
    const t = getStrings();
    host.innerHTML = `
      <footer class="footer-shield-wrap">
        <div class="footer-shield-line">
          <svg viewBox="0 0 28 28" width="26" height="26" fill="none" class="footer-shield-icon" aria-hidden="true">
            <path d="M14 2.5L4.5 6.8V13.5C4.5 20.2 8.6 25 14 26.8C19.4 25 23.5 20.2 23.5 13.5V6.8L14 2.5Z" stroke="currentColor" stroke-width="2" fill="rgba(20,216,236,0.1)"/>
            <path d="M10 14.3L12.8 17.1L18.5 11.4" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"/>
          </svg>
        </div>
        <div class="footer-stay-alert">${t.stayAlert || "STAY ALERT • STAY SECURE"}</div>
        <div class="footer-meta">${t.footer}</div>
      </footer>
    `;
  }

  function getSpeechLocale() {
    const lang = getLanguage();
    if (lang === "hi") return "hi-IN";
    if (lang === "kn") return "kn-IN";
    return "en-IN";
  }

  function wireVoiceMic({ micBtn, extraBtn, inputEl, statusEl, errorEl }) {
    if (!micBtn || !inputEl) return;
    let recognition = null;
    let mediaRecorder = null;
    let mediaStream = null;
    let audioChunks = [];
    let isListening = false;

    const syncButtonMeta = () => {
      const t = getStrings();
      const locale = getSpeechLocale();
      const title = isListening ? t.errors.micStopTitle : t.errors.micBtnTitle;
      micBtn.title = title;
      micBtn.setAttribute("aria-label", title);
      micBtn.setAttribute("data-speech-lang", locale);
      micBtn.classList.toggle("is-listening", isListening);
      if (extraBtn) {
        extraBtn.setAttribute("data-speech-lang", locale);
      }
    };

    const releaseStream = () => {
      if (mediaStream) {
        mediaStream.getTracks().forEach((tr) => tr.stop());
        mediaStream = null;
      }
    };

    const stopIfActive = () => {
      if (isListening && mediaRecorder && mediaRecorder.state !== "inactive") {
        try {
          mediaRecorder.stop();
        } catch {
          // ignore
        }
      }
      if (isListening && recognition) {
        try {
          recognition.stop();
        } catch {
          // ignore
        }
      }
      releaseStream();
      isListening = false;
      syncButtonMeta();
    };

    const blobToBase64 = (blob) =>
      new Promise((resolve, reject) => {
        const reader = new FileReader();
        reader.onload = () => {
          const dataUrl = String(reader.result || "");
          const idx = dataUrl.indexOf(",");
          resolve(idx >= 0 ? dataUrl.slice(idx + 1) : dataUrl);
        };
        reader.onerror = () => reject(new Error("Failed to read recorded audio."));
        reader.readAsDataURL(blob);
      });

    const startSpeechRecognitionFallback = () => {
      const t = getStrings();
      const SpeechRec = window.SpeechRecognition || window.webkitSpeechRecognition;
      if (!SpeechRec) {
        if (statusEl) {
          statusEl.hidden = false;
          statusEl.className = "alert risk-suspicious";
          statusEl.textContent = t.errors.micUnsupported;
        }
        return;
      }

      recognition = new SpeechRec();
      recognition.lang = getSpeechLocale();
      recognition.interimResults = true;
      recognition.continuous = false;

      recognition.onstart = () => {
        isListening = true;
        syncButtonMeta();
        if (errorEl) errorEl.hidden = true;
        if (statusEl) {
          statusEl.hidden = false;
          statusEl.className = "alert risk-safe";
          statusEl.textContent = getStrings().errors.micListening;
        }
      };

      recognition.onresult = (event) => {
        let transcript = "";
        for (let i = 0; i < event.results.length; i++) {
          transcript += event.results[i][0].transcript;
        }
        inputEl.value = transcript.trim();
        if (errorEl) errorEl.hidden = true;
        if (statusEl && event.results[event.results.length - 1].isFinal) {
          statusEl.className = "alert risk-safe";
          statusEl.textContent = getStrings().errors.micCaptured;
        }
      };

      recognition.onerror = () => {
        isListening = false;
        syncButtonMeta();
        if (statusEl) {
          statusEl.hidden = false;
          statusEl.className = "alert risk-suspicious";
          statusEl.textContent = getStrings().errors.micError;
        }
      };

      recognition.onend = () => {
        isListening = false;
        syncButtonMeta();
      };

      recognition.start();
    };

    const toggleMic = async () => {
      const t = getStrings();

      if (isListening) {
        if (mediaRecorder && mediaRecorder.state !== "inactive") {
          mediaRecorder.stop();
        } else if (recognition) {
          recognition.stop();
        }
        return;
      }

      const canRecord =
        navigator.mediaDevices &&
        typeof navigator.mediaDevices.getUserMedia === "function" &&
        typeof window.MediaRecorder !== "undefined";

      if (!canRecord) {
        startSpeechRecognitionFallback();
        return;
      }

      try {
        mediaStream = await navigator.mediaDevices.getUserMedia({ audio: true });
        const mimeOptions = ["audio/webm;codecs=opus", "audio/webm", "audio/mp4", "audio/ogg"];
        const chosenMime = mimeOptions.find(
          (m) => window.MediaRecorder.isTypeSupported && window.MediaRecorder.isTypeSupported(m)
        );
        mediaRecorder = chosenMime
          ? new window.MediaRecorder(mediaStream, { mimeType: chosenMime })
          : new window.MediaRecorder(mediaStream);

        audioChunks = [];
        const recordingLang = getLanguage();

        mediaRecorder.ondataavailable = (ev) => {
          if (ev.data && ev.data.size > 0) {
            audioChunks.push(ev.data);
          }
        };

        mediaRecorder.onstart = () => {
          isListening = true;
          syncButtonMeta();
          if (errorEl) errorEl.hidden = true;
          if (statusEl) {
            statusEl.hidden = false;
            statusEl.className = "alert risk-safe";
            statusEl.textContent = getStrings().errors.micListening;
          }
        };

        mediaRecorder.onstop = async () => {
          isListening = false;
          syncButtonMeta();
          releaseStream();

          const recordedMime = mediaRecorder.mimeType || chosenMime || "audio/webm";
          const audioBlob = new Blob(audioChunks, { type: recordedMime });
          if (audioBlob.size < 100) {
            if (statusEl) {
              statusEl.hidden = false;
              statusEl.className = "alert risk-suspicious";
              statusEl.textContent = getStrings().errors.micNoSpeech;
            }
            return;
          }

          if (statusEl) {
            statusEl.hidden = false;
            statusEl.className = "alert risk-safe";
            statusEl.textContent = getStrings().errors.micTranscribing;
          }

          try {
            const audioBase64 = await blobToBase64(audioBlob);
            const res = await authFetch("/api/transcribe", {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({
                audioBase64,
                mimeType: recordedMime,
                language: recordingLang,
              }),
            });
            const payload = await res.json();
            if (!res.ok) {
              throw new Error((payload && payload.error) || getStrings().errors.onlineRequired);
            }
            const transcript = String(payload.transcript || "").trim();
            if (!transcript) {
              if (statusEl) {
                statusEl.className = "alert risk-suspicious";
                statusEl.textContent = getStrings().errors.micNoSpeech;
              }
              return;
            }
            inputEl.value = inputEl.value.trim()
              ? `${inputEl.value.trim()} ${transcript}`
              : transcript;
            if (errorEl) errorEl.hidden = true;
            if (statusEl) {
              statusEl.className = "alert risk-safe";
              statusEl.textContent = getStrings().errors.micCaptured;
            }
          } catch (err) {
            if (statusEl) {
              statusEl.className = "alert risk-scam";
              statusEl.textContent = (err && err.message) || getStrings().errors.onlineRequired;
            }
          }
        };

        mediaRecorder.start();
      } catch (err) {
        releaseStream();
        if (err && (err.name === "NotAllowedError" || err.name === "PermissionDeniedError")) {
          if (statusEl) {
            statusEl.hidden = false;
            statusEl.className = "alert risk-suspicious";
            statusEl.textContent = t.errors.micError;
          }
          return;
        }
        startSpeechRecognitionFallback();
      }
    };

    syncButtonMeta();
    micBtn.addEventListener("click", toggleMic);
    if (extraBtn) {
      extraBtn.addEventListener("click", toggleMic);
    }

    onLanguageChange(() => {
      stopIfActive();
      if (statusEl) statusEl.hidden = true;
    });
  }

  window.ScamShieldCore = {
    getLanguage,
    setLanguage,
    getStrings,
    onLanguageChange,
    getToken,
    getSessionUser,
    requireProtectedPage,
    initAuthPage,
    authFetch,
    signup,
    login,
    verifyEmail,
    loginWithGoogle,
    logout,
    deleteAccount,
    riskLevelFromResult,
    getLocalizedChannel,
    formatDate,
    fetchHistory,
    fetchScanById,
    deleteScanById,
    clearHistory,
    fetchSettings,
    updateSettings,
    initTheme,
    toggleTheme,
    renderNavbar,
    renderCyberHero,
    renderFooter,
    getSpeechLocale,
    wireVoiceMic,
  };
})();
