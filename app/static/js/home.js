/**
 * Interactive landing page handlers:
 * 1. Hero 3-module illustrative Threat-Analysis Deck state cycler
 * 2. Accessible 3-module & threat-category interactive tabs
 * 3. Live backend walkthrough connected to SMS, URL, and Digital-Arrest APIs
 * 4. Privacy & access-scope interactive filter
 *
 * Uses safe DOM creation (createElement + textContent) with zero raw HTML parsing.
 */
(function () {
  "use strict";

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) {
      node.className = className;
    }
    if (text !== undefined && text !== null) {
      node.textContent = String(text);
    }
    return node;
  }

  function clearChildren(node) {
    while (node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  const prefersReducedMotion =
    window.matchMedia &&
    window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  // --------------------------------------------------------------------------
  // 1. Hero 3-Module Illustrative Task Deck State Cycler
  // --------------------------------------------------------------------------
  const deckStateEl = document.getElementById("hero-deck-state");
  const deckCycleBtn = document.getElementById("hero-deck-cycle");
  const deckCards = document.querySelectorAll("[data-deck-index]");

  const DECK_STATES = [
    {
      key: "analyzing",
      label: "State: Analyzing cues",
      highlight: 1,
      badges: ["Review needed", "Analyzing text", "Analysis complete"]
    },
    {
      key: "review",
      label: "State: Review needed",
      highlight: 0,
      badges: ["Review needed", "Complete", "Coercion flagged"]
    },
    {
      key: "complete",
      label: "State: Analysis complete",
      highlight: 2,
      badges: ["Complete", "Inspected", "Guidance ready"]
    },
    {
      key: "received",
      label: "State: Input received",
      highlight: 0,
      badges: ["Received", "Queued", "Standby"]
    }
  ];

  let deckIndex = 0;
  let deckTimer = null;

  function applyDeckState(idx) {
    const state = DECK_STATES[idx % DECK_STATES.length];
    if (deckStateEl) {
      deckStateEl.textContent = state.label;
      deckStateEl.setAttribute("data-state", state.key);
    }
    deckCards.forEach(function (card, cardIdx) {
      card.classList.toggle("is-highlighted", cardIdx === state.highlight);
      const badge = card.querySelector("[data-deck-badge]");
      if (badge && state.badges[cardIdx]) {
        badge.textContent = state.badges[cardIdx];
      }
    });
  }

  function stopDeckAutoCycle() {
    if (deckTimer !== null) {
      window.clearInterval(deckTimer);
      deckTimer = null;
    }
  }

  if (deckCards.length && deckStateEl) {
    if (deckCycleBtn) {
      deckCycleBtn.addEventListener("click", function () {
        stopDeckAutoCycle();
        deckIndex = (deckIndex + 1) % DECK_STATES.length;
        applyDeckState(deckIndex);
      });
    }

    deckCards.forEach(function (card, idx) {
      card.addEventListener("mouseenter", function () {
        stopDeckAutoCycle();
        deckCards.forEach(function (c, i) {
          c.classList.toggle("is-highlighted", i === idx);
        });
      });
    });

    if (!prefersReducedMotion) {
      deckTimer = window.setInterval(function () {
        deckIndex = (deckIndex + 1) % DECK_STATES.length;
        applyDeckState(deckIndex);
      }, 3600);
    }
  }

  // --------------------------------------------------------------------------
  // 2. Equal 3-Module & Threat Category Interactive Tabs
  // --------------------------------------------------------------------------
  const TAB_CONTENT = {
    message: {
      module: "Message Analyser",
      btnId: "tab-btn-message",
      href: "/message-analyser",
      ctaLabel: "Open Message Analyser",
      scenarios: {
        banking_upi: {
          badge: "Illustrative Scenario · Banking & UPI",
          example:
            "URGENT: Your bank KYC expires tonight. Visit our verification link and submit your OTP + UPI PIN to avoid account freeze.",
          indicators: [
            "Bank impersonation",
            "Urgent freeze threat",
            "OTP / UPI PIN demand"
          ],
          title: "Message Analyser · Banking & UPI Phishing",
          desc:
            "Fraudsters send urgent KYC, PAN, or UPI reward lures claiming instant account suspension so victims rush without checking their real banking app.",
          action:
            "Do not click links or share OTP/UPI PIN. Check account notices directly inside your official bank app."
        },
        delivery: {
          badge: "Illustrative Scenario · Delivery Scams",
          example:
            "Parcel stalled due to incomplete address. Pay Rs. 25 re-delivery charge today or item will be returned to sender.",
          indicators: [
            "Courier impersonation",
            "Small fee payment bait",
            "Unverified payment link"
          ],
          title: "Message Analyser · Fake Delivery Fee SMS",
          desc:
            "Small Rs. 15–50 redelivery fee messages coax victims into entering card numbers or approving UPI collect mandates on clone payment pages.",
          action:
            "Track orders strictly inside the merchant app or official courier portal you originally ordered from."
        },
        digital_arrest: {
          badge: "Illustrative Scenario · Digital Arrest Text",
          example:
            "Notice from Enforcement Desk: Illegal parcel linked to your Aadhaar. Join urgent video verification immediately or FIR executes.",
          indicators: [
            "Law-enforcement impersonation",
            "Arrest & FIR intimidation",
            "Off-channel video demand"
          ],
          title: "Message Analyser · Coercion Script Precursor",
          desc:
            "Scammers often initiate digital-arrest fraud with an official-looking WhatsApp or SMS notice before escalating onto a continuous video call.",
          action:
            "Do not respond or join video calls with unknown officers. Verify independently via local police or dial 1930."
        },
        links: {
          badge: "Illustrative Scenario · Link-Laden SMS",
          example:
            "Electricity supply will disconnect in 2 hours. Clear bill immediately through bit-style short link to keep power active.",
          indicators: [
            "Utility shutoff pressure",
            "Shortened obfuscated destination",
            "Personal mobile contact"
          ],
          title: "Message Analyser · Utility & Embedded Link Lures",
          desc:
            "High-pressure disconnection notices embed deceptive links or unknown 10-digit helpline numbers instead of official billing portals.",
          action:
            "Pay utility bills only through verified government portals or trusted biller apps."
        }
      }
    },
    url: {
      module: "URL Analyser",
      btnId: "tab-btn-url",
      href: "/url-analyser",
      ctaLabel: "Open URL Analyser",
      scenarios: {
        banking_upi: {
          badge: "Illustrative Scenario · Bank Subdomain Decoy",
          example: "sbi.co.in.kyc-verify-portal.invalid/login",
          indicators: [
            "Trusted brand placed in subdomain",
            "Deep subdomain nesting",
            "Inspected as text (never fetched)"
          ],
          title: "URL Analyser · Misleading Subdomain Anatomy",
          desc:
            "Attackers prepend a familiar bank name to the left so on small phone screens only the bank string shows while a stranger owns the real host on the right.",
          action:
            "Read the registrable domain directly before the first single slash. Close suspicious links without visiting."
        },
        delivery: {
          badge: "Illustrative Scenario · Shortened Tracking Link",
          example: "short-redir.invalid/track-parcel-fee",
          indicators: [
            "Redirect target hidden",
            "Urgency fee lure context",
            "Zero destination guarantees"
          ],
          title: "URL Analyser · Shortened URL Obfuscation",
          desc:
            "Link shorteners mask the true host until a click resolves redirects and reveals IP metadata—so text inspection flags destinations as unverified.",
          action:
            "Avoid opening short links from unexpected parcel alerts; check status in your merchant order history."
        },
        digital_arrest: {
          badge: "Illustrative Scenario · Raw IP & APK Host",
          example: "192.0.2.45:8080/court-notice/case-app.apk",
          indicators: [
            "Raw IP address host",
            "Direct APK payload suffix",
            "Fake legal / court wording"
          ],
          title: "URL Analyser · Fake Warrant & APK Links",
          desc:
            "Impersonators sometimes send links pointing directly to downloadable Android APKs framed as cybercrime 'verification forms' or FIR viewers.",
          action:
            "Indian courts and police never issue APK apps via raw IP addresses. Never download or install."
        },
        links: {
          badge: "Illustrative Scenario · Look-Alike Punycode",
          example: "xn--hdfc-lure-check.invalid/account-update",
          indicators: [
            "Punycode / homograph characters",
            "Sensitive account-update path",
            "Mismatch against official domain"
          ],
          title: "URL Analyser · Look-Alike & Punycode Domains",
          desc:
            "Look-alike spellings and non-ASCII domain tricks visually imitate trusted portals while registering an attacker-controlled domain.",
          action:
            "Type official domains manually or use saved bookmarks instead of clicking forwarded links."
        }
      }
    },
    arrest: {
      module: "Digital Arrest",
      btnId: "tab-btn-arrest",
      href: "/digital-arrest",
      ctaLabel: "Open Digital-Arrest Guide",
      scenarios: {
        banking_upi: {
          badge: "Illustrative Scenario · 'Safe Account' Demand",
          example:
            "To clear your money-laundering clearance, liquidate your savings and send a refundable deposit to the RBI verification account.",
          indicators: [
            "'Safe-account' transfer myth",
            "Secrecy & isolation command",
            "Urgency before arrest threat"
          ],
          title: "Digital Arrest · Financial Extraction Stage",
          desc:
            "After scaring victims with fabricated case files, callers claim bank funds must be transferred to an 'escrow' or 'RBI verification' account—which goes straight to scammers.",
          action:
            "No court, RBI, CBI, or police officer asks you to transfer money to prove innocence. Hang up immediately."
        },
        delivery: {
          badge: "Illustrative Scenario · Customs Parcel Pretext",
          example:
            "Courier Customs Desk: An international parcel under your Aadhaar contains illegal items; transfer now to a cybercrime desk on Skype.",
          indicators: [
            "Courier-to-police call transfer",
            "Aadhaar / SIM misuse lie",
            "Immediate video-call escalation"
          ],
          title: "Digital Arrest · Fake Parcel Trigger",
          desc:
            "Many digital-arrest scams open with an automated IVR or caller claiming a blocked FedEx/DHL/customs package before transferring you to a fake officer.",
          action:
            "Disconnect calmly. Verify with a trusted family member and report impersonation threats at cybercrime.gov.in."
        },
        digital_arrest: {
          badge: "Illustrative Scenario · Continuous Video Surveillance",
          example:
            "You are under digital arrest on this Skype room. Lock your door, keep your camera on, and do not speak to family until clearance completes.",
          indicators: [
            "Video-call custody claim",
            "Staged uniform / police backdrop",
            "Strict anti-family secrecy order"
          ],
          title: "Digital Arrest · Psychological Isolation Cycle",
          desc:
            "By forcing continuous video surveillance and forbidding contact with family or bank staff, impersonators prevent common-sense reality checks.",
          action:
            "Indian law enforcement NEVER conducts 'digital arrests'. Hanging up a video call is always safe and legal."
        },
        links: {
          badge: "Illustrative Scenario · Forged FIR & Warrant Link",
          example:
            "Download confidential Supreme Court Digital Arrest Warrant notice from portal link while staying live on video call.",
          indicators: [
            "Forged legal seal & warrant ID",
            "Untrusted notice download",
            "Coerced immediate compliance"
          ],
          title: "Digital Arrest · Forged Warrant Documents",
          desc:
            "Fake officers send doctored PDFs or shady portal links bearing stolen government emblems to heighten panic and pressure victims into paying.",
          action:
            "Ignore forged PDFs/links, step away from the call, and contact helpline 1930 or your nearest police station."
        }
      }
    }
  };

  let activeTabKey = "message";
  let activeScenarioKey = "banking_upi";

  const tabButtons = document.querySelectorAll(".td-tab[data-tab]");
  const scenarioButtons = document.querySelectorAll(".td-chip-btn[data-scenario]");
  const tabPanelEl = document.getElementById("tab-panel");
  const tabPreviewModule = document.getElementById("tab-preview-module");
  const tabPreviewBadge = document.getElementById("tab-preview-badge");
  const tabPreviewExample = document.getElementById("tab-preview-example");
  const tabPreviewIndicators = document.getElementById("tab-preview-indicators");
  const tabDetailTitle = document.getElementById("tab-detail-title");
  const tabDetailDesc = document.getElementById("tab-detail-desc");
  const tabDetailAction = document.getElementById("tab-detail-action");
  const tabCtaLink = document.getElementById("tab-cta-link");

  function renderInteractiveTabPanel() {
    const mod = TAB_CONTENT[activeTabKey] || TAB_CONTENT.message;
    const scenario = mod.scenarios[activeScenarioKey] || mod.scenarios.banking_upi;

    tabButtons.forEach(function (btn) {
      const isSelected = btn.getAttribute("data-tab") === activeTabKey;
      btn.classList.toggle("is-active", isSelected);
      btn.setAttribute("aria-selected", String(isSelected));
    });

    scenarioButtons.forEach(function (btn) {
      btn.classList.toggle(
        "is-active",
        btn.getAttribute("data-scenario") === activeScenarioKey
      );
    });

    if (tabPanelEl) {
      tabPanelEl.setAttribute("aria-labelledby", mod.btnId);
      tabPanelEl.classList.remove("is-fading");
      void tabPanelEl.offsetWidth;
      tabPanelEl.classList.add("is-fading");
    }

    if (tabPreviewModule) tabPreviewModule.textContent = mod.module;
    if (tabPreviewBadge) tabPreviewBadge.textContent = scenario.badge;
    if (tabPreviewExample) tabPreviewExample.textContent = scenario.example;
    if (tabDetailTitle) tabDetailTitle.textContent = scenario.title;
    if (tabDetailDesc) tabDetailDesc.textContent = scenario.desc;
    if (tabDetailAction) tabDetailAction.textContent = scenario.action;
    if (tabCtaLink) {
      tabCtaLink.setAttribute("href", mod.href);
      tabCtaLink.textContent = mod.ctaLabel;
    }
    if (tabPreviewIndicators) {
      clearChildren(tabPreviewIndicators);
      scenario.indicators.forEach(function (text) {
        tabPreviewIndicators.appendChild(el("span", "td-ind-chip", text));
      });
    }
  }

  tabButtons.forEach(function (btn, idx) {
    btn.addEventListener("click", function () {
      activeTabKey = btn.getAttribute("data-tab") || "message";
      renderInteractiveTabPanel();
    });
    btn.addEventListener("keydown", function (event) {
      if (event.key === "ArrowRight" || event.key === "ArrowLeft") {
        event.preventDefault();
        const dir = event.key === "ArrowRight" ? 1 : -1;
        const nextBtn =
          tabButtons[(idx + dir + tabButtons.length) % tabButtons.length];
        activeTabKey = nextBtn.getAttribute("data-tab") || "message";
        nextBtn.focus();
        renderInteractiveTabPanel();
      }
    });
  });

  scenarioButtons.forEach(function (btn) {
    btn.addEventListener("click", function () {
      activeScenarioKey = btn.getAttribute("data-scenario") || "banking_upi";
      renderInteractiveTabPanel();
    });
  });

  // --------------------------------------------------------------------------
  // 3. Live Interactive Walkthrough (Real Backend APIs for SMS, URL & Arrest)
  // --------------------------------------------------------------------------
  const modeButtons = document.querySelectorAll(".td-mode-btn[data-mode]");
  const modePanes = {
    sms: document.getElementById("pane-mode-sms"),
    url: document.getElementById("pane-mode-url"),
    arrest: document.getElementById("pane-mode-arrest")
  };
  const outputEl = document.getElementById("landing-sms-output");

  function renderWalkthroughEmpty(message) {
    if (!outputEl) return;
    clearChildren(outputEl);
    const box = el("div", "lp-demo-empty");
    box.id = "landing-sms-placeholder";
    box.appendChild(el("strong", "", "Live output panel"));
    box.appendChild(el("p", "", message));
    outputEl.appendChild(box);
  }

  function renderWalkthroughError(title, message) {
    if (!outputEl) return;
    clearChildren(outputEl);
    const banner = el("div", "banner banner--urgent");
    banner.setAttribute("role", "alert");
    banner.appendChild(el("strong", "banner__title", title));
    banner.appendChild(el("p", "banner__text", message));
    outputEl.appendChild(banner);
  }

  let requestSeq = 0;

  modeButtons.forEach(function (btn) {
    btn.addEventListener("click", function () {
      requestSeq += 1;
      const selectedMode = btn.getAttribute("data-mode") || "sms";
      modeButtons.forEach(function (b) {
        const isSel = b.getAttribute("data-mode") === selectedMode;
        b.classList.toggle("is-active", isSel);
        b.setAttribute("aria-selected", String(isSel));
      });
      Object.keys(modePanes).forEach(function (key) {
        if (modePanes[key]) {
          modePanes[key].hidden = key !== selectedMode;
        }
      });
      renderWalkthroughEmpty(
        "Submit an input above to view live Flask API results, matched indicators, and safety guidance."
      );
    });
  });

  // --- Mode 1: Real SMS Analyser (/api/analyze/sms) ---
  const smsForm = document.getElementById("landing-sms-form");
  const smsInput = document.getElementById("landing-sms-input");
  const smsCounter = document.getElementById("landing-sms-counter");
  const smsSubmit = document.getElementById("landing-sms-submit");
  const smsClear = document.getElementById("landing-sms-clear");
  const smsSampleBtns = document.querySelectorAll(".landing-sample-btn");

  const SMS_SAMPLES = {
    phishing_kyc:
      "URGENT: Your SBI KYC is suspended today and your account will be blocked within 2 hours. Visit http://example-verify-kyc.invalid/login and enter your OTP immediately.",
    upi_scam:
      "Dear customer, your UPI account is blocked. Send Rs. 1 to verify at http://upi-claim.invalid or call 9876543210 immediately.",
    delivery_scam:
      "IndiaPost parcel pending address update. Pay Rs. 25 re-delivery fee at http://post-track.invalid/pay to avoid return.",
    benign_message:
      "Hey, are we still meeting for lunch at 1:30 PM near the library?"
  };

  function updateSmsCounter() {
    if (!smsCounter || !smsInput) return;
    const maxLen = Number(smsInput.getAttribute("maxlength")) || 5000;
    const len = smsInput.value.length;
    smsCounter.textContent = len + " / " + maxLen;
    smsCounter.classList.toggle("is-warning", len >= Math.floor(maxLen * 0.9));
  }

  function renderSmsResult(data) {
    clearChildren(outputEl);
    const finalAssess = data.final_assessment || {};
    const ml = data.model_prediction || {};
    const rule = data.rule_analysis || {};
    const badgeKind = finalAssess.badge_kind || "info";

    const card = el("div", "lp-demo-result lp-demo-result--" + badgeKind);

    const head = el("div", "lp-demo-result__head");
    const titleWrap = el("div");
    titleWrap.appendChild(el("span", "eyebrow", "Live SMS Analysis Result"));
    const titleRow = el("div", "lp-demo-result__title-row");
    titleRow.appendChild(el("h3", "lp-demo-result__title", "Final Assessment:"));
    titleRow.appendChild(
      el("span", "badge badge--" + badgeKind, finalAssess.label || "Advisory")
    );
    titleWrap.appendChild(titleRow);
    head.appendChild(titleWrap);
    card.appendChild(head);
    card.appendChild(
      el("p", "lp-demo-result__summary", finalAssess.explanation || "")
    );

    const grid = el("div", "engine-grid");
    const mlKind =
      ml.status === "ok"
        ? ml.predicted_label === "scam"
          ? "urgent"
          : "calm"
        : "caution";
    const mlCard = el("div", "engine-card engine-card--" + mlKind);
    const mlHead = el("div", "engine-card__head");
    mlHead.appendChild(el("span", "eyebrow", "ML Classifier (SMS Dataset)"));
    if (ml.status === "ok") {
      mlHead.appendChild(
        el(
          "span",
          "badge badge--" + (ml.predicted_label === "scam" ? "urgent" : "calm"),
          ml.predicted_display || ml.predicted_label
        )
      );
      mlCard.appendChild(mlHead);

      const stats = el("dl", "engine-stats");
      [
        ["Class", String(ml.predicted_label || "").toUpperCase()],
        ["Confidence", ml.confidence_percent + "%"],
        ["Scam Prob.", ml.scam_probability_percent + "%"]
      ].forEach(function (pair) {
        const div = el("div");
        div.appendChild(el("dt", "", pair[0]));
        div.appendChild(el("dd", "", pair[1]));
        stats.appendChild(div);
      });
      mlCard.appendChild(stats);

      if (Array.isArray(ml.top_indicators) && ml.top_indicators.length > 0) {
        const sigWrap = el("div", "engine-card__signals");
        sigWrap.appendChild(
          el("span", "engine-card__sublabel", "Top text indicators detected:")
        );
        const chips = el("ul", "signal-chips");
        ml.top_indicators.forEach(function (sig) {
          const dirClass = sig.direction === "scam_leaning" ? "scam" : "benign";
          const li = el("li", "signal-chip signal-chip--" + dirClass);
          li.appendChild(el("span", "", sig.label));
          li.appendChild(
            el(
              "span",
              "signal-chip__dir",
              sig.direction === "scam_leaning" ? "+" : "-"
            )
          );
          chips.appendChild(li);
        });
        sigWrap.appendChild(chips);
        mlCard.appendChild(sigWrap);
      }
    } else {
      mlHead.appendChild(el("span", "badge badge--caution", "Unavailable"));
      mlCard.appendChild(mlHead);
      mlCard.appendChild(el("p", "card__text", ml.notice || "Model unavailable."));
    }
    grid.appendChild(mlCard);

    const ruleCat = rule.category || {};
    const ruleKind = ruleCat.badge_kind || "info";
    const ruleCard = el("div", "engine-card engine-card--" + ruleKind);
    const ruleHead = el("div", "engine-card__head");
    ruleHead.appendChild(el("span", "eyebrow", "Contextual Rule Engine"));
    ruleHead.appendChild(
      el("span", "badge badge--" + ruleKind, ruleCat.label || "Rule Score")
    );
    ruleCard.appendChild(ruleHead);
    ruleCard.appendChild(
      el("p", "engine-card__score", "Score: " + rule.score + " / 100")
    );

    const indicators = (rule.matched_indicators || []).concat(
      rule.matched_combinations || []
    );
    if (indicators.length > 0) {
      const indList = el("ul", "plain-list");
      indicators.slice(0, 4).forEach(function (item) {
        indList.appendChild(
          el("li", "", item.title + " (+" + item.contribution + " pts)")
        );
      });
      ruleCard.appendChild(indList);
    } else {
      ruleCard.appendChild(
        el(
          "p",
          "card__text",
          "No known phishing or coercion rule patterns matched."
        )
      );
    }
    grid.appendChild(ruleCard);
    card.appendChild(grid);

    if (
      Array.isArray(data.recommended_actions) &&
      data.recommended_actions.length > 0
    ) {
      const recBlock = el("div", "lp-demo-result__recs");
      recBlock.appendChild(el("h4", "result-block__title", "Safety Recommendations"));
      const ul = el("ul", "plain-list");
      data.recommended_actions.slice(0, 3).forEach(function (act) {
        ul.appendChild(el("li", "", act));
      });
      recBlock.appendChild(ul);
      card.appendChild(recBlock);
    }
    outputEl.appendChild(card);
  }

  if (smsForm && smsInput && outputEl) {
    smsInput.addEventListener("input", function () {
      smsSampleBtns.forEach(function (b) {
        b.classList.remove("is-active");
      });
      updateSmsCounter();
    });
    updateSmsCounter();

    smsSampleBtns.forEach(function (btn) {
      btn.addEventListener("click", function () {
        const key = btn.getAttribute("data-sample");
        if (key && SMS_SAMPLES[key]) {
          smsInput.value = SMS_SAMPLES[key];
          smsSampleBtns.forEach(function (b) {
            b.classList.toggle("is-active", b === btn);
          });
          updateSmsCounter();
          smsInput.focus();
        }
      });
    });

    if (smsClear) {
      smsClear.addEventListener("click", function () {
        smsInput.value = "";
        smsSampleBtns.forEach(function (b) {
          b.classList.remove("is-active");
        });
        updateSmsCounter();
        renderWalkthroughEmpty(
          "Submit an SMS, URL, or checklist selection above to view live Flask API results."
        );
        smsInput.focus();
      });
    }

    smsForm.addEventListener("submit", async function (event) {
      event.preventDefault();
      const message = smsInput.value;
      if (!message || !message.trim()) {
        renderWalkthroughError(
          "Input Required",
          "Please enter an SMS message or pick a sample first."
        );
        smsInput.focus();
        return;
      }
      if (smsSubmit) {
        smsSubmit.disabled = true;
        smsSubmit.classList.add("is-loading");
        smsSubmit.textContent = "Analyzing...";
      }
      const seq = ++requestSeq;
      try {
        const res = await fetch("/api/analyze/sms", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ message: message })
        });
        const data = await res.json();
        if (seq !== requestSeq) return;
        if (!res.ok) {
          renderWalkthroughError(
            "Unable to Analyse SMS",
            data.error || "Validation error."
          );
        } else {
          renderSmsResult(data);
        }
      } catch (_err) {
        renderWalkthroughError(
          "Connection Error",
          "Could not reach the local analysis service."
        );
      } finally {
        if (smsSubmit) {
          smsSubmit.disabled = false;
          smsSubmit.classList.remove("is-loading");
          smsSubmit.textContent = "Analyze SMS Live";
        }
      }
    });
  }

  // --- Mode 2: Real URL Analyser (/api/analyze-url) ---
  const urlForm = document.getElementById("landing-url-form");
  const urlInput = document.getElementById("landing-url-input");
  const urlSubmit = document.getElementById("landing-url-submit");
  const urlClear = document.getElementById("landing-url-clear");
  const urlSampleBtns = document.querySelectorAll(".landing-url-sample");

  const URL_SAMPLES = {
    subdomain: "http://sbi.co.in.kyc-verify-update.xyz/login?otp=verify",
    ip_apk: "http://192.0.2.45:8080/update/bank-support-app.apk",
    shortener: "https://bit.ly/example-parcel-update",
    official: "https://cybercrime.gov.in/"
  };

  function renderUrlResult(data) {
    clearChildren(outputEl);
    const local = data.local_analysis || {};
    const cat = local.category || {};
    const badgeKind = cat.badge_kind || "info";

    const card = el("div", "lp-demo-result lp-demo-result--" + badgeKind);
    const head = el("div", "lp-demo-result__head");
    const titleWrap = el("div");
    titleWrap.appendChild(
      el("span", "eyebrow", "Live Text-Only URL Analysis Result")
    );
    const titleRow = el("div", "lp-demo-result__title-row");
    titleRow.appendChild(
      el("h3", "lp-demo-result__title", "Local Risk Score: " + local.score + " / 100")
    );
    titleRow.appendChild(el("span", "badge badge--" + badgeKind, cat.label || "Inspected"));
    titleWrap.appendChild(titleRow);
    head.appendChild(titleWrap);
    card.appendChild(head);
    card.appendChild(el("p", "lp-demo-result__summary", cat.summary || ""));

    const meta = el("dl", "meta-grid");
    [
      ["Inspected Host", local.hostname || "-"],
      ["Registrable Domain", local.registrable_domain || "Non-public / IP host"],
      ["Handling Status", local.destination_status || "Inspected as text only"]
    ].forEach(function (pair) {
      const box = el("div");
      box.appendChild(el("dt", "", pair[0]));
      box.appendChild(el("dd", "mono-text", pair[1]));
      meta.appendChild(box);
    });
    card.appendChild(meta);

    if (Array.isArray(local.matched_indicators) && local.matched_indicators.length > 0) {
      const listWrap = el("div", "lp-demo-result__recs");
      listWrap.appendChild(
        el("h4", "result-block__title", "Matched Structural Indicators")
      );
      const ul = el("ul", "plain-list");
      local.matched_indicators.slice(0, 4).forEach(function (item) {
        ul.appendChild(
          el("li", "", item.title + " (+" + item.contribution + " pts) — " + item.why_it_matters)
        );
      });
      listWrap.appendChild(ul);
      card.appendChild(listWrap);
    }

    if (Array.isArray(local.recommended_actions) && local.recommended_actions.length > 0) {
      const recs = el("div", "lp-demo-result__recs");
      recs.appendChild(el("h4", "result-block__title", "Recommended Actions"));
      const ul = el("ul", "plain-list");
      local.recommended_actions.slice(0, 3).forEach(function (a) {
        ul.appendChild(el("li", "", a));
      });
      recs.appendChild(ul);
      card.appendChild(recs);
    }
    outputEl.appendChild(card);
  }

  if (urlForm && urlInput && outputEl) {
    urlSampleBtns.forEach(function (btn) {
      btn.addEventListener("click", function () {
        const key = btn.getAttribute("data-url-sample");
        if (key && URL_SAMPLES[key]) {
          urlInput.value = URL_SAMPLES[key];
          urlSampleBtns.forEach(function (b) {
            b.classList.toggle("is-active", b === btn);
          });
          urlInput.focus();
        }
      });
    });

    if (urlClear) {
      urlClear.addEventListener("click", function () {
        urlInput.value = "";
        urlSampleBtns.forEach(function (b) {
          b.classList.remove("is-active");
        });
        renderWalkthroughEmpty(
          "Submit an SMS, URL, or checklist selection above to view live Flask API results."
        );
        urlInput.focus();
      });
    }

    urlForm.addEventListener("submit", async function (event) {
      event.preventDefault();
      const rawUrl = urlInput.value;
      if (!rawUrl || !rawUrl.trim()) {
        renderWalkthroughError(
          "URL Required",
          "Please enter a link (starting with http or https) or pick a sample first."
        );
        urlInput.focus();
        return;
      }
      if (urlSubmit) {
        urlSubmit.disabled = true;
        urlSubmit.classList.add("is-loading");
        urlSubmit.textContent = "Inspecting...";
      }
      const seq = ++requestSeq;
      try {
        const res = await fetch("/api/analyze-url", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ url: rawUrl, consent_external: false })
        });
        const data = await res.json();
        if (seq !== requestSeq) return;
        if (!res.ok) {
          renderWalkthroughError(
            "Unable to Inspect URL",
            data.error || "Please provide a valid http/https link."
          );
        } else {
          renderUrlResult(data);
        }
      } catch (_err) {
        renderWalkthroughError(
          "Connection Error",
          "Could not reach the local URL inspection service."
        );
      } finally {
        if (urlSubmit) {
          urlSubmit.disabled = false;
          urlSubmit.classList.remove("is-loading");
          urlSubmit.textContent = "Inspect URL Live";
        }
      }
    });
  }

  // --- Mode 3: Real Digital-Arrest Checklist (/api/digital-arrest-checklist) ---
  const arrestForm = document.getElementById("landing-arrest-form");
  const arrestSubmit = document.getElementById("landing-arrest-submit");
  const arrestClear = document.getElementById("landing-arrest-clear");

  function renderArrestResult(data) {
    clearChildren(outputEl);
    const badgeKind = data.badge_kind || "info";
    const card = el("div", "lp-demo-result lp-demo-result--" + badgeKind);
    const head = el("div", "lp-demo-result__head");
    const titleWrap = el("div");
    titleWrap.appendChild(
      el("span", "eyebrow", "Live Digital-Arrest Checklist Result")
    );
    const titleRow = el("div", "lp-demo-result__title-row");
    titleRow.appendChild(
      el("h3", "lp-demo-result__title", data.headline || "Checklist Assessment")
    );
    const countLabel =
      data.selected_count > 0
        ? data.selected_count +
          " warning sign" +
          (data.selected_count === 1 ? "" : "s")
        : "0 selected";
    titleRow.appendChild(el("span", "badge badge--" + badgeKind, countLabel));
    titleWrap.appendChild(titleRow);
    head.appendChild(titleWrap);
    card.appendChild(head);
    card.appendChild(el("p", "lp-demo-result__summary", data.summary || ""));

    if (Array.isArray(data.immediate_steps) && data.immediate_steps.length > 0) {
      const recBlock = el("div", "lp-demo-result__recs");
      recBlock.appendChild(el("h4", "result-block__title", "Immediate Safety Actions"));
      const ul = el("ul", "plain-list");
      data.immediate_steps.slice(0, 4).forEach(function (step) {
        ul.appendChild(el("li", "", step));
      });
      recBlock.appendChild(ul);
      card.appendChild(recBlock);
    }
    outputEl.appendChild(card);
  }

  if (arrestForm && outputEl) {
    if (arrestClear) {
      arrestClear.addEventListener("click", function () {
        arrestForm
          .querySelectorAll('input[name="landing_signs"]')
          .forEach(function (cb) {
            cb.checked = false;
          });
        renderWalkthroughEmpty(
          "Submit an SMS, URL, or checklist selection above to view live Flask API results."
        );
      });
    }

    arrestForm.addEventListener("submit", async function (event) {
      event.preventDefault();
      const signs = Array.prototype.slice
        .call(arrestForm.querySelectorAll('input[name="landing_signs"]:checked'))
        .map(function (cb) {
          return cb.value;
        });

      if (arrestSubmit) {
        arrestSubmit.disabled = true;
        arrestSubmit.classList.add("is-loading");
        arrestSubmit.textContent = "Assessing...";
      }
      const seq = ++requestSeq;
      try {
        const res = await fetch("/api/digital-arrest-checklist", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ signs: signs })
        });
        const data = await res.json();
        if (seq !== requestSeq) return;
        if (!res.ok) {
          renderWalkthroughError(
            "Unable to Evaluate Checklist",
            data.error || "Invalid checklist payload."
          );
        } else {
          renderArrestResult(data);
        }
      } catch (_err) {
        renderWalkthroughError(
          "Connection Error",
          "Could not reach the local checklist service."
        );
      } finally {
        if (arrestSubmit) {
          arrestSubmit.disabled = false;
          arrestSubmit.classList.remove("is-loading");
          arrestSubmit.textContent = "Assess Warning Signs Live";
        }
      }
    });
  }

  // --------------------------------------------------------------------------
  // 4. Privacy & Scope Interactive Filter
  // --------------------------------------------------------------------------
  const scopeFilterBtns = document.querySelectorAll("[data-scope-filter]");
  const scopePanels = document.querySelectorAll("[data-scope-group]");

  scopeFilterBtns.forEach(function (btn) {
    btn.addEventListener("click", function () {
      const filter = btn.getAttribute("data-scope-filter") || "all";
      scopeFilterBtns.forEach(function (b) {
        b.classList.toggle("is-active", b === btn);
      });
      scopePanels.forEach(function (panel) {
        const grp = panel.getAttribute("data-scope-group");
        const visible = filter === "all" || filter === grp;
        panel.hidden = !visible;
      });
    });
  });
})();
