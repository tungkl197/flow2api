const FLOW_ORIGIN = "https://flow.google.com";
const FLOW_COOKIE_URL = "https://flow.google.com/projects";
const FLOW_SESSION_NAMES = new Set(["OSID", "__Secure-OSID"]);
const GOOGLE_HTTP_AUTH_NAMES = new Set(["SID", "HSID", "APISID"]);
const GOOGLE_HTTPS_AUTH_NAMES = new Set([
  "SSID",
  "SAPISID",
  "__Secure-1PSID",
  "__Secure-3PSID"
]);

let sessionConfig = null;
let configLoaded = false;
let isSubmitting = false;
let isCompleted = false;

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function loadSessionConfig() {
  if (configLoaded) {
    return sessionConfig;
  }
  configLoaded = true;
  try {
    const res = await fetch(chrome.runtime.getURL("session_config.json"), {
      cache: "no-store"
    });
    if (!res.ok) {
      return null;
    }
    const parsed = await res.json();
    if (parsed && parsed.apiBaseUrl && parsed.sessionId && parsed.secret) {
      sessionConfig = parsed;
    }
  } catch (err) {
    console.warn("[Flow2API Login] session_config.json not found:", err);
  }
  return sessionConfig;
}

function isFlowAppUrl(rawUrl) {
  if (!rawUrl) return false;
  try {
    const u = new URL(rawUrl);
    if (u.hostname !== "flow.google.com") return false;
    const cleanPath = (u.pathname || "/").replace(/\/+$/, "") || "/";
    if (
      cleanPath === "/about" ||
      cleanPath.endsWith("/about") ||
      cleanPath.startsWith("/_") ||
      cleanPath.includes("/SetSID") ||
      cleanPath.includes("/CheckCookie")
    ) {
      return false;
    }
    return true;
  } catch (_) {
    return false;
  }
}

function hasRequiredCookies(cookies) {
  if (!Array.isArray(cookies) || cookies.length === 0) return false;
  let hasFlowSession = false;
  let hasGoogleHttpAuth = false;
  let hasGoogleHttpsAuth = false;
  for (const c of cookies) {
    if (!c || !c.name || !c.value) continue;
    if (c.partitionKey) continue;
    if (FLOW_SESSION_NAMES.has(c.name)) {
      hasFlowSession = true;
    }
    if (GOOGLE_HTTP_AUTH_NAMES.has(c.name)) {
      hasGoogleHttpAuth = true;
    }
    if (GOOGLE_HTTPS_AUTH_NAMES.has(c.name)) {
      hasGoogleHttpsAuth = true;
    }
  }
  return hasFlowSession && hasGoogleHttpAuth && hasGoogleHttpsAuth;
}

async function getFlowCookies() {
  const rawCookies = await chrome.cookies.getAll({ url: FLOW_COOKIE_URL });
  return (rawCookies || []).filter((c) => c && !c.partitionKey);
}

async function inspectFlowPage(tabId) {
  try {
    const results = await chrome.scripting.executeScript({
      target: { tabId },
      world: "MAIN",
      func: () => {
        if (document.readyState !== "complete") {
          return { ready: false, email: "" };
        }
        if (location.hostname !== "flow.google.com") {
          return { ready: false, email: "" };
        }

        const html = document.documentElement ? document.documentElement.innerHTML : "";
        const hasBoqFrontend = html.includes("boq_labs-ai-sandbox-frontend_");
        let hasSessionId = html.includes('"FdrFJe"');
        let email = "";

        try {
          if (window.WIZ_global_data) {
            if (window.WIZ_global_data.FdrFJe) {
              hasSessionId = true;
            }
            if (typeof window.WIZ_global_data.oPEP7c === "string") {
              const candidate = window.WIZ_global_data.oPEP7c.trim();
              if (candidate.includes("@")) {
                email = candidate;
              }
            }
          }
        } catch (_) {}

        if (!email && html) {
          const m = html.match(/"oPEP7c"\s*:\s*"([^"\\]+@[^"\\]+)"/);
          if (m && m[1]) {
            email = m[1].trim();
          }
        }

        return {
          ready: Boolean(hasBoqFrontend && hasSessionId && email),
          email
        };
      }
    });
    return (results && results[0] && results[0].result) || { ready: false, email: "" };
  } catch (err) {
    return { ready: false, email: "" };
  }
}

async function showSyncBanner(tabId, text, isError = false) {
  try {
    await chrome.scripting.executeScript({
      target: { tabId },
      func: (msg, errMode) => {
        let el = document.getElementById("__flow2api_login_banner__");
        if (!el) {
          el = document.createElement("div");
          el.id = "__flow2api_login_banner__";
          el.style.cssText = [
            "position:fixed",
            "top:16px",
            "right:16px",
            "z-index:2147483647",
            "padding:12px 18px",
            "border-radius:10px",
            "max-width:420px",
            "word-break:break-word",
            "font:600 13px/1.4 system-ui,-apple-system,sans-serif",
            "box-shadow:0 10px 25px rgba(0,0,0,0.25)",
            "color:#fff",
            "transition:all 0.2s ease"
          ].join(";");
          document.body.appendChild(el);
        }
        el.style.background = errMode ? "#dc2626" : "#2563eb";
        el.textContent = msg;
      },
      args: [text, isError]
    });
  } catch (_) {}
}

async function closeAllBrowserWindows() {
  try {
    const wins = await chrome.windows.getAll({});
    for (const w of wins) {
      if (w && w.id !== undefined) {
        await chrome.windows.remove(w.id).catch(() => {});
      }
    }
  } catch (_) {}
}

async function checkAndSyncLogin() {
  if (isSubmitting || isCompleted) return;
  const cfg = await loadSessionConfig();
  if (!cfg) return;

  let tabs = [];
  try {
    tabs = await chrome.tabs.query({ url: ["https://flow.google.com/*"] });
  } catch (_) {
    return;
  }

  const readyTab = tabs.find((t) => t && t.id && t.status === "complete" && isFlowAppUrl(t.url));
  if (!readyTab) return;

  let initialCookies = [];
  try {
    initialCookies = await getFlowCookies();
  } catch (_) {
    return;
  }

  if (!hasRequiredCookies(initialCookies)) {
    return;
  }

  const pageInfo = await inspectFlowPage(readyTab.id);
  if (!pageInfo.ready || !pageInfo.email) {
    return;
  }

  isSubmitting = true;
  await showSyncBanner(
    readyTab.id,
    `Flow2API: Detected ${pageInfo.email}, syncing session...`,
    false
  );

  // Let initial Google RotateCookies / SIDTS rotation settle before exporting cookies
  await sleep(1500);

  let cookies = initialCookies;
  try {
    const refreshed = await getFlowCookies();
    if (hasRequiredCookies(refreshed)) {
      cookies = refreshed;
    }
  } catch (_) {}

  const cookiePayload = JSON.stringify({
    url: FLOW_ORIGIN,
    cookies
  });

  try {
    const callbackUrl = `${cfg.apiBaseUrl.replace(/\/+$/, "")}/api/tokens/browser-login/callback`;
    const resp = await fetch(callbackUrl, {
      method: "POST",
      headers: {
        "Content-Type": "application/json"
      },
      body: JSON.stringify({
        session_id: cfg.sessionId,
        secret: cfg.secret,
        email: pageInfo.email,
        google_cookies: cookiePayload
      })
    });

    let body = {};
    try {
      body = await resp.json();
    } catch (_) {}

    isCompleted = true;
    if (resp.ok && body && body.success) {
      await showSyncBanner(readyTab.id, "Flow2API: Account saved! Closing browser...", false);
      setTimeout(() => {
        closeAllBrowserWindows();
      }, 600);
    } else {
      const errMsg = (body && (body.detail || body.error || body.message)) || `HTTP ${resp.status}`;
      await showSyncBanner(readyTab.id, `Flow2API Error: ${errMsg}`, true);
      setTimeout(() => {
        closeAllBrowserWindows();
      }, 1000);
    }
  } catch (err) {
    isSubmitting = false;
    console.error("[Flow2API Login] Callback error:", err);
  }
}

chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  if (changeInfo.status === "complete" && tab && isFlowAppUrl(tab.url)) {
    checkAndSyncLogin();
  }
});

chrome.cookies.onChanged.addListener((changeInfo) => {
  if (!changeInfo || changeInfo.removed || !changeInfo.cookie) return;
  if (FLOW_SESSION_NAMES.has(changeInfo.cookie.name)) {
    setTimeout(checkAndSyncLogin, 1000);
  }
});

if (chrome.alarms) {
  chrome.alarms.create("flow2api-login-check", { periodInMinutes: 0.25 });
  chrome.alarms.onAlarm.addListener((alarm) => {
    if (alarm && alarm.name === "flow2api-login-check") {
      checkAndSyncLogin();
    }
  });
}

setInterval(() => {
  checkAndSyncLogin();
}, 1500);

checkAndSyncLogin();
