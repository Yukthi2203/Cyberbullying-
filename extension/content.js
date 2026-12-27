// RIO Cyberbullying Detection - Content Script
// Scans visible comments and open Instagram DM messages on explicitly enabled
// sites, batches requests through the background service worker, and blurs
// flagged text with safe textContent UI.

(() => {
  if (window.__rioContentLoaded) return;
  window.__rioContentLoaded = true;

  const COMMENT_SELECTORS = [
    // Teammate's YouTube selectors (reused)
    "ytd-comment-view-model #content-text",
    "ytd-comment-renderer #content-text",
    // Reddit
    'shreddit-comment [slot="comment"]',
    'div[data-testid="comment"]',
    ".comment .usertext-body .md",
    // X / Twitter
    'article [data-testid="tweetText"]',
    // GitHub / Hacker News / Stack Overflow / generic comment containers
    ".js-comment-body",
    ".commtext",
    ".s-prose.comment-copy",
    ".comment-body",
    ".comment-content",
    ".comment-text",
    '[role="comment"]',
    // RIO local test page / opt-in public comment markup
    ".rio-comment",
    "[data-rio-comment]",
  ].join(", ");

  // Instagram DMs do not use public-comment markup. Only inspect message text
  // inside an open conversation; never scan the inbox list or compose box.
  function getCommentCandidates() {
    const candidates = Array.from(document.querySelectorAll(COMMENT_SELECTORS));
    const isInstagramThread =
      location.hostname === "www.instagram.com" &&
      /^\/direct\/(?:t\/[^/]+|inbox\/[^/]+)/.test(location.pathname);

    if (isInstagramThread) {
      const messageNodes = document.querySelectorAll(
        'main [dir="auto"], [role="main"] [dir="auto"]'
      );
      for (const el of messageNodes) {
        // Keep only the deepest matching text node to avoid duplicate counts
        // for the nested wrappers Instagram uses around a single message.
        if (!el.querySelector('[dir="auto"]')) {
          candidates.push(el);
        }
      }
    }

    return candidates;
  }

  // Never read inputs, passwords, editable regions, or private fields.
  const FORBIDDEN_SELECTOR = [
    "input",
    "textarea",
    "select",
    "option",
    "form",
    '[type="password"]',
    '[contenteditable=""]',
    '[contenteditable="true"]',
    '[contenteditable="plaintext-only"]',
    '[role="textbox"]',
    '[role="searchbox"]',
    '[role="combobox"]',
    "[data-private]",
    ".private",
    '[aria-label*="password" i]',
  ].join(", ");

  const DEBOUNCE_MS = 350;
  const MAX_BATCH_SIZE = 20;
  const MAX_TEXT_LENGTH = 2000;
  const MIN_TEXT_LENGTH = 3;
  const SHORT_ABUSE_PATTERN = /^(?:f\s*u|fu+)$/i;

  const REASONS = {
    Threat: "The model read this as a threat of harm.",
    "Hate Speech": "The model read this as an attack on a group or identity.",
    Harassment: "The model read this as targeted, hostile behaviour.",
    Insult: "The model read this as insulting or belittling someone.",
  };

  let active = false;
  let generation = 0;
  let lastUrl = location.href;
  let debounceTimer = null;
  let discoverTimer = null;
  let mutationObserver = null;
  let intersectionObserver = null;
  let mockMode = false;
  let apiOffline = false;

  // Per-element state so each DOM node is only scored once per generation/text.
  const processedElements = new WeakMap();
  const originalInlineStyles = new WeakMap();
  // Elements currently observed by IntersectionObserver.
  let observedElements = new WeakSet();
  // Pending queue: normalizedKey -> Set<Element>
  const pendingQueue = new Map();
  // Local tab-level cache to avoid duplicate messages when scrolling back/forth.
  const localVerdictCache = new Map();

  const notice = document.createElement("div");
  notice.className = "rio-notice";

  function normalizeText(text) {
    if (typeof text !== "string") return "";
    return text.replace(/\s+/g, " ").trim().slice(0, MAX_TEXT_LENGTH);
  }

  function textForElement(el) {
    const text = normalizeText(el.textContent);
    const isInstagramThread =
      location.hostname === "www.instagram.com" &&
      /^\/direct\/(?:t\/[^/]+|inbox\/[^/]+)/.test(location.pathname);
    return isInstagramThread ? text.replace(/^you:\s*/i, "") : text;
  }

  function currentOrigin() {
    return location.protocol === "file:" ? "file://" : location.origin;
  }

  function isForbiddenElement(el) {
    if (!(el instanceof Element)) return true;
    if (el.closest(".rio-warning, .rio-notice, #rio-selection-toast")) return true;
    if (el.matches(FORBIDDEN_SELECTOR) || el.closest(FORBIDDEN_SELECTOR)) return true;
    if (el.querySelector('input, textarea, select, [contenteditable="true"], [type="password"]')) {
      return true;
    }
    return false;
  }

  function isElementVisible(el) {
    if (!el.isConnected) return false;
    if (typeof el.checkVisibility === "function") {
      if (!el.checkVisibility({ checkOpacity: true, checkVisibilityCSS: true })) {
        return false;
      }
    }
    const rect = el.getBoundingClientRect();
    return rect.width > 0 && rect.height > 0;
  }

  function updateNotice() {
    if (!active) {
      notice.remove();
      return;
    }
    notice.classList.remove("rio-notice-demo", "rio-notice-offline");
    if (apiOffline) {
      notice.classList.add("rio-notice-offline");
      notice.textContent = "SafeShield \u2022 API offline";
    } else if (mockMode) {
      notice.classList.add("rio-notice-demo");
      notice.textContent = "SafeShield \u2022 Demo mode active";
    } else {
      notice.textContent = "SafeShield \u2022 Protection active";
    }
    if (!notice.isConnected && document.body) {
      document.body.appendChild(notice);
    }
  }

  function setElementHidden(el, hidden, forgetOriginal = false) {
    if (hidden) {
      if (!originalInlineStyles.has(el)) {
        originalInlineStyles.set(el, {
          filter: [el.style.getPropertyValue("filter"), el.style.getPropertyPriority("filter")],
          userSelect: [el.style.getPropertyValue("user-select"), el.style.getPropertyPriority("user-select")],
        });
      }
      el.classList.add("rio-hidden");
      el.style.setProperty("filter", "blur(7px)", "important");
      el.style.setProperty("user-select", "none", "important");
      return;
    }

    el.classList.remove("rio-hidden");
    const original = originalInlineStyles.get(el);
    if (original) {
      for (const [property, [value, priority]] of [
        ["filter", original.filter],
        ["user-select", original.userSelect],
      ]) {
        if (value) el.style.setProperty(property, value, priority);
        else el.style.removeProperty(property);
      }
      if (forgetOriginal) originalInlineStyles.delete(el);
    }
  }

  function clearWarningFor(el) {
    setElementHidden(el, false, true);
    const next = el.nextElementSibling;
    if (next && next.classList.contains("rio-warning")) {
      next.remove();
    }
  }

  function cleanup() {
    if (debounceTimer) {
      clearTimeout(debounceTimer);
      debounceTimer = null;
    }
    if (discoverTimer) {
      clearTimeout(discoverTimer);
      discoverTimer = null;
    }
    if (intersectionObserver) {
      intersectionObserver.disconnect();
      intersectionObserver = null;
    }
    observedElements = new WeakSet();
    pendingQueue.clear();
    document.querySelectorAll(".rio-warning").forEach((node) => node.remove());
    document.querySelectorAll(".rio-hidden").forEach((node) => setElementHidden(node, false, true));
    notice.remove();
  }

  function renderWarning(el, verdict) {
    clearWarningFor(el);
    // Instagram applies several competing styles to message text. Set an
    // inline important blur as well so flagged short DMs are actually obscured.
    setElementHidden(el, true);

    const severity = (verdict.severity || "MEDIUM").toUpperCase();
    const severityWord =
      severity === "HIGH" ? "High" : severity === "LOW" ? "Low" : "Medium";
    const confidencePct = Math.round((verdict.confidence || 0) * 100);

    const warning = document.createElement("div");
    warning.className = "rio-warning";
    warning.dataset.severity = severity;
    warning.setAttribute("role", "note");

    const info = document.createElement("div");
    info.className = "rio-warning-info";

    const brand = document.createElement("span");
    brand.className = "rio-warning-brand";
    brand.textContent = "SafeShield";

    const label = document.createElement("span");
    label.className = "rio-warning-label";
    label.textContent = verdict.primary_label || "Flagged";

    const badge = document.createElement("span");
    badge.className = "rio-severity-badge";
    const sq = document.createElement("span");
    sq.className = "rio-sev-square";
    sq.dataset.severity = severity;
    sq.setAttribute("aria-hidden", "true");
    const sevText = document.createElement("span");
    sevText.textContent = severityWord;
    badge.append(sq, sevText);

    const confidence = document.createElement("span");
    confidence.className = "rio-confidence";
    confidence.textContent = `${confidencePct}% confidence`;

    info.append(brand, label, badge, confidence);

    if (mockMode) {
      const demoTag = document.createElement("span");
      demoTag.className = "rio-demo-tag";
      demoTag.textContent = "Demo";
      info.appendChild(demoTag);
    }

    const button = document.createElement("button");
    button.type = "button";
    button.className = "rio-toggle-btn";
    button.textContent = "Show";
    button.setAttribute("aria-expanded", "false");
    button.addEventListener("click", () => {
      const isNowHidden = !el.classList.contains("rio-hidden");
      setElementHidden(el, isNowHidden);
      button.textContent = isNowHidden ? "Show" : "Hide";
      button.setAttribute("aria-expanded", String(!isNowHidden));
    });

    const why = document.createElement("button");
    why.type = "button";
    why.className = "rio-toggle-btn";
    why.textContent = "Why?";
    why.setAttribute("aria-expanded", "false");

    const reason = document.createElement("div");
    reason.className = "rio-reason";
    reason.hidden = true;
    const meaning = document.createElement("div");
    meaning.textContent = REASONS[verdict.primary_label] || "This comment looks abusive.";
    reason.appendChild(meaning);
    if (verdict.scores) {
      const scores = document.createElement("div");
      scores.className = "rio-confidence";
      scores.textContent = Object.entries(verdict.scores)
        .sort((a, b) => b[1] - a[1])
        .map(([name, value]) => `${name} ${Math.round(value * 100)}%`)
        .join(" \u00b7 ");
      reason.appendChild(scores);
    }
    why.addEventListener("click", () => {
      reason.hidden = !reason.hidden;
      why.setAttribute("aria-expanded", String(!reason.hidden));
    });

    const actions = document.createElement("div");
    actions.className = "rio-actions";
    actions.append(why, button);

    warning.append(info, actions, reason);
    el.after(warning);
  }

  function applyVerdictToElement(el, key, verdict, currentGen) {
    if (!active || currentGen !== generation || !el.isConnected) return false;
    if (isForbiddenElement(el)) return false;
    const liveKey = textForElement(el);
    if (liveKey !== key) return false;

    processedElements.set(el, { key, generation: currentGen });
    if (verdict.is_cyberbullying) {
      renderWarning(el, verdict);
    } else {
      clearWarningFor(el);
    }
    return true;
  }

  async function reportProcessedItems(items) {
    if (!items.length || !active) return;
    try {
      await chrome.runtime.sendMessage({
        type: "RIO_RECORD_TAB_RESULTS",
        url: location.href,
        pageTitle: document.title || "",
        items,
      });
    } catch {
      // Extension context may be invalidated during reload.
    }
  }

  async function flushQueue() {
    debounceTimer = null;
    if (!active || pendingQueue.size === 0) return;

    const currentGen = generation;
    const keys = Array.from(pendingQueue.keys()).slice(0, MAX_BATCH_SIZE);
    const batchMap = new Map();
    for (const key of keys) {
      batchMap.set(key, pendingQueue.get(key));
      pendingQueue.delete(key);
    }

    // Apply cached and known short-form verdicts immediately. This rule is
    // local so brief DMs like "fu" are caught even if the API is stale/offline.
    const toAsk = [];
    const instantReport = [];
    for (const [key, elements] of batchMap.entries()) {
      if (localVerdictCache.has(key)) {
        const verdict = localVerdictCache.get(key);
        for (const el of elements) {
          if (applyVerdictToElement(el, key, verdict, currentGen)) {
            instantReport.push({
              is_cyberbullying: verdict.is_cyberbullying,
              primary_label: verdict.primary_label,
              severity: verdict.severity,
              confidence: verdict.confidence,
              text: key,
              snippet: key,
              demo: mockMode,
            });
          }
        }
      } else if (SHORT_ABUSE_PATTERN.test(key)) {
        const verdict = {
          is_cyberbullying: true,
          primary_label: "Insult",
          severity: "MEDIUM",
          confidence: 0.9,
          scores: null,
        };
        localVerdictCache.set(key, verdict);
        for (const el of elements) {
          if (applyVerdictToElement(el, key, verdict, currentGen)) {
            instantReport.push({
              ...verdict,
              text: key,
              snippet: key,
              demo: mockMode,
            });
          }
        }
      } else {
        toAsk.push(key);
      }
    }

    if (instantReport.length > 0) {
      reportProcessedItems(instantReport);
    }

    if (toAsk.length > 0) {
      try {
        const response = await chrome.runtime.sendMessage({
          type: "RIO_ANALYZE_BATCH",
          texts: toAsk,
        });

        if (!active || currentGen !== generation) return;

        mockMode = response?.mockMode === true;
        apiOffline = response?.offline === true;
        updateNotice();

        const results = response?.results || {};
        const reportItems = [];

        for (const key of toAsk) {
          const verdict = results[key];
          if (!verdict) continue;
          localVerdictCache.set(key, verdict);
          const elements = batchMap.get(key) || new Set();
          for (const el of elements) {
            if (applyVerdictToElement(el, key, verdict, currentGen)) {
              reportItems.push({
                is_cyberbullying: verdict.is_cyberbullying,
                primary_label: verdict.primary_label,
                severity: verdict.severity,
                confidence: verdict.confidence,
                text: key,
                snippet: key,
                demo: mockMode,
              });
            }
          }
        }

        if (reportItems.length > 0) {
          reportProcessedItems(reportItems);
        }
      } catch {
        apiOffline = true;
        updateNotice();
      }
    }

    if (pendingQueue.size > 0 && active) {
      debounceTimer = setTimeout(flushQueue, DEBOUNCE_MS);
    }
  }

  function queueElement(el) {
    if (!active || isForbiddenElement(el) || !isElementVisible(el)) return;
    const key = textForElement(el);
    if (key.length < MIN_TEXT_LENGTH && !SHORT_ABUSE_PATTERN.test(key)) return;

    const prev = processedElements.get(el);
    if (prev && prev.generation === generation && prev.key === key) return;

    let set = pendingQueue.get(key);
    if (!set) {
      set = new Set();
      pendingQueue.set(key, set);
    }
    set.add(el);

    if (debounceTimer) clearTimeout(debounceTimer);
    debounceTimer = setTimeout(flushQueue, DEBOUNCE_MS);
  }

  function ensureIntersectionObserver() {
    if (intersectionObserver) return intersectionObserver;
    intersectionObserver = new IntersectionObserver(
      (entries) => {
        if (!active) return;
        for (const entry of entries) {
          if (entry.isIntersecting) {
            queueElement(entry.target);
          }
        }
      },
      { root: null, rootMargin: "200px 0px", threshold: 0.01 }
    );
    return intersectionObserver;
  }

  function discoverComments() {
    discoverTimer = null;
    if (!active) return;

    // Handle SPA route transitions (e.g. YouTube / Reddit navigation).
    if (location.href !== lastUrl) {
      lastUrl = location.href;
      generation += 1;
      cleanup();
      updateNotice();
      chrome.runtime.sendMessage({ type: "RIO_RESET_TAB", url: location.href }).catch(() => {});
    }

    const observer = ensureIntersectionObserver();
    const candidates = getCommentCandidates();
    for (const el of candidates) {
      if (isForbiddenElement(el)) continue;
      if (!observedElements.has(el)) {
        observedElements.add(el);
        observer.observe(el);
      } else {
        // Re-check text changes on recycled SPA comment nodes if visible.
        const key = textForElement(el);
        const prev = processedElements.get(el);
        if (prev && (prev.generation !== generation || prev.key !== key)) {
          queueElement(el);
        }
      }
    }
  }

  function scheduleDiscovery() {
    if (!active || discoverTimer) return;
    discoverTimer = setTimeout(discoverComments, 250);
  }

  function isRioOwnMutation(mutation) {
    const target = mutation.target;
    if (target instanceof Element && target.closest(".rio-warning, .rio-notice, #rio-selection-toast")) {
      return true;
    }
    if (mutation.type === "childList" && mutation.addedNodes.length > 0) {
      const onlyRio = Array.from(mutation.addedNodes).every(
        (node) =>
          node instanceof Element &&
          (node.classList.contains("rio-warning") ||
            node.classList.contains("rio-notice") ||
            node.id === "rio-selection-toast")
      );
      if (onlyRio) return true;
    }
    return false;
  }

  function ensureMutationObserver() {
    if (mutationObserver) return;
    mutationObserver = new MutationObserver((mutations) => {
      if (!active) return;
      if (mutations.every(isRioOwnMutation)) return;
      scheduleDiscovery();
    });
    mutationObserver.observe(document.documentElement, {
      childList: true,
      subtree: true,
      characterData: true,
    });
  }

  async function syncState() {
    try {
      const data = await chrome.storage.local.get({
        enabled: false,
        enabledSites: [],
        health: { online: false, mockMode: false, checkedAt: 0 },
      });
      const origin = currentOrigin();
      const shouldRun =
        data.enabled === true &&
        Array.isArray(data.enabledSites) &&
        data.enabledSites.includes(origin);

      const wasOffline = apiOffline;
      mockMode = data.health?.mockMode === true;
      apiOffline = data.health?.checkedAt > 0 && data.health?.online === false;

      if (shouldRun && !active) {
        active = true;
        generation += 1;
        updateNotice();
        ensureMutationObserver();
        // Reset tab counters once for this activation if starting fresh.
        chrome.runtime.sendMessage({ type: "RIO_RESET_TAB", url: location.href }).catch(() => {});
        discoverComments();
      } else if (!shouldRun && active) {
        active = false;
        generation += 1;
        cleanup();
      } else if (shouldRun && active) {
        updateNotice();
        // Retry unscanned visible comments when the API comes back online.
        if (wasOffline && !apiOffline) {
          if (intersectionObserver) {
            intersectionObserver.disconnect();
            intersectionObserver = null;
          }
          observedElements = new WeakSet();
          discoverComments();
        }
      }
    } catch {
      // Ignore context invalidation.
    }
  }

  chrome.runtime.onMessage.addListener((msg) => {
    if (msg?.type === "RIO_STATE_CHANGED") {
      syncState();
    }
  });

  chrome.storage.onChanged.addListener((changes, area) => {
    if (area === "local" && (changes.enabled || changes.enabledSites || changes.health)) {
      syncState();
    }
  });

  window.addEventListener("popstate", scheduleDiscovery);
  window.addEventListener("yt-navigate-finish", scheduleDiscovery);

  syncState();
})();
