(function () {
  "use strict";

  const prefersReducedMotion =
    window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  // Anatomical lower labial rostral mouth notch in cobra-cutout.png (1280x720)
  const MOUTH_ANCHOR_U = 0.4962;
  const MOUTH_ANCHOR_V = 0.4265;
  const MOUTH_ANCHOR_DEPTH = 0.910;
  const NECK_PIVOT_U = 0.5000;
  const NECK_PIVOT_V = 0.6600;
  const TONGUE_SINGLE_MS = 1040;
  const TONGUE_DOUBLE_MS = 1560;
  const TONGUE_IDLE_MIN_MS = 4400;
  const TONGUE_IDLE_SPAN_MS = 6400;
  const POINTER_IDLE_AFTER_MS = 850;

  // Restrained 3-layer wildlife studio photography postures
  // Smoothly shifts from deep petroleum-green (Nominal) -> molten-amber (Elevated) -> deep blood-burgundy (Strike)
  const POSTURES = {
    emerald: {
      rgb: [0.204, 0.827, 0.600],         // #34D399 irises
      envReflect: [0.090, 0.420, 0.349],  // #176B59 restrained emerald scale reflection
      bgTint: "rgba(6, 32, 29, 0.40)",    // #06201D petroleum atmosphere
      haloPrimary: "rgba(11, 48, 42, 0.72)",   // #0B302A diffuse environmental light
      haloSecondary: "rgba(6, 32, 29, 0.52)",  // #06201D secondary midground wash
      haloOuter: "rgba(4, 9, 9, 0.28)",        // #040909 secondary dark falloff
      rimVeilCore: "rgba(23, 107, 89, 0.20)",  // #176B59 soft silhouette separation
      rimVeilMid: "rgba(11, 48, 42, 0.30)",
      label: "Shield nominal",
      tone: "emerald"
    },
    gold: {
      rgb: [0.961, 0.725, 0.259],         // #F5B942 irises
      envReflect: [0.541, 0.361, 0.102],  // #8A5C1A restrained molten-amber reflection
      bgTint: "rgba(31, 21, 7, 0.38)",
      haloPrimary: "rgba(62, 40, 12, 0.66)",
      haloSecondary: "rgba(34, 22, 7, 0.48)",
      haloOuter: "rgba(12, 9, 5, 0.26)",
      rimVeilCore: "rgba(138, 92, 26, 0.17)",
      rimVeilMid: "rgba(62, 40, 12, 0.28)",
      label: "Elevated PoW & recon",
      tone: "gold"
    },
    crimson: {
      rgb: [0.973, 0.443, 0.443],         // #F87171 irises
      envReflect: [0.561, 0.114, 0.196],  // #8F1D32 deep blood-burgundy reflection
      bgTint: "rgba(33, 6, 13, 0.42)",
      haloPrimary: "rgba(68, 12, 24, 0.70)",
      haloSecondary: "rgba(36, 7, 14, 0.52)",
      haloOuter: "rgba(14, 4, 7, 0.26)",
      rimVeilCore: "rgba(143, 29, 50, 0.19)",
      rimVeilMid: "rgba(68, 12, 24, 0.30)",
      label: "Active deception",
      tone: "crimson"
    }
  };

  // Real sampled rolling 60-second time-series buckets (zero synthetic baseline waves)
  const BINS = 60;
  const initNow = Date.now();
  const initialTimestamps = [];
  for (let i = 0; i < BINS; i++) {
    initialTimestamps.push(initNow - (BINS - 1 - i) * 1000);
  }

  const state = {
    stage: "serpent",
    wheelAccum: 0,
    lastStageSwitchMS: 0,

    events: [],
    trappedPeers: [],
    selectedModule: "all",
    searchQuery: "",
    paused: false,
    maxEvents: 220,
    lastEventID: 0,
    prevSnap: null,
    currentRps: 0,

    selectedEventID: null,
    lastTriggerRow: null,
    activeDrawerEvent: null,
    baitRevealed: false,
    jsonWrap: true,
    jsonAllCollapsed: false,
    jsonCollapsedPaths: new Set(),

    liveSyncPosture: true,
    activePostureKey: "emerald",
    irisCurrent: [0.204, 0.827, 0.600],
    irisTarget: [0.204, 0.827, 0.600],
    envCurrent: [0.090, 0.420, 0.349],
    envTarget: [0.090, 0.420, 0.349],
    threatPulse: 0,
    autoPostureRevertTimer: 0,

    // Calm-vigilance non-mechanical serpent behavior & kinematics state
    pointerTargetX: 0,
    pointerTargetY: 0,
    pointerX: 0,
    pointerY: 0,
    headTiltRad: 0,
    neckSway: 0,
    breathScalar: 0,
    portraitZoom: 1.0,
    lastPointerMoveMS: -9999,
    idleBlend: 1.0,
    animTimeSec: 0,

    // Alternating natural stillness & occasional slow orientation adjustments
    vigilPhase: "still",
    vigilTimerSec: 2.8,
    idleGoalX: 0.03,
    idleGoalY: -0.02,
    idleGoalTiltRad: 0.005,
    idleGoalNeckSway: 0.0002,
    organicSeq: 17,

    // Occasional anatomical forked tongue flick (single or brief double-flick)
    tongueStartMS: -9999,
    tongueDurationMS: TONGUE_SINGLE_MS,
    tongueDouble: false,
    tongueAsym: 1,
    nextIdleTongueMS: performance.now() + 3400,

    // Honest sampled telemetry buffers
    histTimestamps: initialTimestamps,
    histClean: new Array(BINS).fill(0),
    histTrap: new Array(BINS).fill(0),
    histTime: new Array(36).fill(0),
    histPow: new Array(36).fill(0),
    histVenom: new Array(36).fill(0),
    accClean: 0,
    accTrap: 0,
    accTime: 0,
    accPow: 0,
    accVenom: 0,

    // Interactive chart state
    chartScale: "linear",
    chartHoverIdx: -1
  };

  window.__cobraPerf = {
    running: false,
    fps: 0,
    avgFrameMS: 0,
    frameCount: 0
  };

  const el = {
    topPostureChip: document.getElementById("top-posture-chip"),
    topPostureText: document.getElementById("top-posture-text"),
    fleetStatusText: document.getElementById("fleet-status-text"),
    topRps: document.getElementById("top-rps"),
    headerBrain: document.getElementById("header-brain-mode"),
    connDot: document.getElementById("conn-dot"),
    connLabel: document.getElementById("conn-label"),
    workspaceModeTag: document.getElementById("workspace-mode-tag"),
    stageSerpentBtn: document.getElementById("stage-serpent-btn"),
    stageDeckBtn: document.getElementById("stage-deck-btn"),
    enterDeckBtn: document.getElementById("enter-deck-btn"),

    serpentHero: document.getElementById("serpent-hero"),
    heroHalo: document.getElementById("hero-halo"),
    heroPulseRing: document.getElementById("hero-pulse-ring"),
    heroWordmarkWrap: document.getElementById("hero-wordmark-wrap"),
    serpentCanvas: document.getElementById("serpent-webgl"),
    tongueCanvas: document.getElementById("serpent-tongue"),
    orbBtns: Array.from(document.querySelectorAll(".jewel-orb")),
    orbLiveSync: document.getElementById("orb-live-sync"),
    uptime: document.getElementById("uptime-readout"),

    tierPillGemini: document.getElementById("tier-pill-gemini"),
    tierTextGemini: document.getElementById("tier-text-gemini"),
    tierPillOllama: document.getElementById("tier-pill-ollama"),
    tierTextOllama: document.getElementById("tier-text-ollama"),
    tierPillImmune: document.getElementById("tier-pill-immune"),
    tierTextImmune: document.getElementById("tier-text-immune"),
    mAntibodies: document.getElementById("m-antibodies"),
    mQuarantined: document.getElementById("m-quarantined"),
    mPoisonBlocked: document.getElementById("m-poison-blocked"),
    mTopPersona: document.getElementById("m-top-persona"),

    commandDeck: document.getElementById("command-deck"),
    streamStage: document.getElementById("streamgraph-stage"),
    streamCanvas: document.getElementById("streamgraph-canvas"),
    chartTooltip: document.getElementById("chart-tooltip"),
    scaleLinearBtn: document.getElementById("scale-linear-btn"),
    scaleSqrtBtn: document.getElementById("scale-sqrt-btn"),
    mCleanPasses: document.getElementById("m-clean-passes"),
    mInterceptedCount: document.getElementById("m-intercepted-count"),
    sinkholeNodesBadge: document.getElementById("sinkhole-nodes-badge"),
    sinkholeArc: document.getElementById("sinkhole-arc"),
    gaugeActiveVal: document.getElementById("gauge-active-val"),
    peerList: document.getElementById("peer-list"),

    mActiveTrapped: document.getElementById("m-active-trapped"),
    mTotalTrapped: document.getElementById("m-total-trapped"),
    mTimeSeconds: document.getElementById("m-time-seconds"),
    mTimeHours: document.getElementById("m-time-hours"),
    mPowHashes: document.getElementById("m-pow-hashes"),
    mPowIssued: document.getElementById("m-pow-issued"),
    mPowSolved: document.getElementById("m-pow-solved"),
    mArgonFed: document.getElementById("m-argon-fed"),
    mCanaryAlerts: document.getElementById("m-canary-alerts"),
    footerBrainStats: document.getElementById("footer-brain-stats"),

    kpiSparkTrap: document.getElementById("kpi-spark-trap"),
    kpiSparkTime: document.getElementById("kpi-spark-time"),
    kpiSparkPow: document.getElementById("kpi-spark-pow"),
    kpiSparkVenom: document.getElementById("kpi-spark-venom"),
    spTrapLine: document.getElementById("sp-trap-line"),
    spTrapArea: document.getElementById("sp-trap-area"),
    spTimeLine: document.getElementById("sp-time-line"),
    spTimeArea: document.getElementById("sp-time-area"),
    spPowLine: document.getElementById("sp-pow-line"),
    spPowArea: document.getElementById("sp-pow-area"),
    spVenomLine: document.getElementById("sp-venom-line"),
    spVenomArea: document.getElementById("sp-venom-area"),

    segFilter: document.getElementById("segmented-filter"),
    slidingPill: document.getElementById("sliding-pill"),
    segBtns: Array.from(document.querySelectorAll(".tab-btn")),
    searchInput: document.getElementById("search-input"),
    pauseBtn: document.getElementById("pause-btn"),
    clearBtn: document.getElementById("clear-btn"),
    tbody: document.getElementById("event-tbody"),

    drawerBackdrop: document.getElementById("drawer-backdrop"),
    drawer: document.getElementById("forensic-drawer"),
    drawerClose: document.getElementById("drawer-close"),
    drawerTitle: document.getElementById("drawer-title"),
    fEventId: document.getElementById("f-event-id"),
    fSeverityBadge: document.getElementById("f-severity-badge"),
    fSeverityText: document.getElementById("f-severity-text"),
    fFp: document.getElementById("f-fp"),
    fIp: document.getElementById("f-ip"),
    fTime: document.getElementById("f-time"),
    fTarget: document.getElementById("f-target"),
    fObfBadge: document.getElementById("f-obf-badge"),
    fRawTag: document.getElementById("f-raw-tag"),
    fRaw: document.getElementById("f-raw"),
    fCanonical: document.getElementById("f-canonical"),
    fTransforms: document.getElementById("f-transforms"),
    fStegoBadge: document.getElementById("f-stego-badge"),
    fModule: document.getElementById("f-module"),
    fVector: document.getElementById("f-vector"),
    fPersona: document.getElementById("f-persona"),
    fTier: document.getElementById("f-tier"),
    fStegoToken: document.getElementById("f-stego-token"),
    revealBaitBtn: document.getElementById("reveal-bait-btn"),
    fDetail: document.getElementById("f-detail"),
    fCostMs: document.getElementById("f-cost-ms"),
    fCostCrypto: document.getElementById("f-cost-crypto"),
    fJson: document.getElementById("f-json"),
    fJsonMeta: document.getElementById("f-json-meta"),
    jsonWrapBtn: document.getElementById("json-wrap-btn"),
    jsonCollapseBtn: document.getElementById("json-collapse-btn")
  };

  let syncHeroAnimationLoop = function () {};

  /* ---------------- Full-Stage View Switch ---------------- */
  function setStage(nextStage) {
    const normalized = nextStage === "deck" ? "deck" : "serpent";
    if (state.stage === normalized) return;
    state.stage = normalized;
    state.wheelAccum = 0;
    state.lastStageSwitchMS = performance.now();
    document.body.setAttribute("data-stage", normalized);

    const isSerpent = normalized === "serpent";
    el.stageSerpentBtn.classList.toggle("is-active", isSerpent);
    el.stageSerpentBtn.setAttribute("aria-selected", String(isSerpent));
    el.stageDeckBtn.classList.toggle("is-active", !isSerpent);
    el.stageDeckBtn.setAttribute("aria-selected", String(!isSerpent));

    syncHeroAnimationLoop();

    if (!isSerpent) {
      window.scrollTo(0, 0);
      setTimeout(function () {
        resizeStreamgraph();
        renderStreamgraph();
        syncTabUnderline();
      }, 30);
    } else {
      closeForensicDrawer();
    }
  }
  window.__setStage = setStage;

  el.stageSerpentBtn.addEventListener("click", function () { setStage("serpent"); });
  el.stageDeckBtn.addEventListener("click", function () { setStage("deck"); });
  el.enterDeckBtn.addEventListener("click", function () { setStage("deck"); });

  window.addEventListener("wheel", function (e) {
    if (!el.drawer.hidden) return;
    const now = performance.now();
    if (now - state.lastStageSwitchMS < 520) return;

    if (state.stage === "serpent" && e.deltaY > 0) {
      state.wheelAccum += e.deltaY;
      if (state.wheelAccum > 55) {
        setStage("deck");
      }
    } else if (state.stage === "deck" && window.scrollY <= 0 && e.deltaY < 0) {
      state.wheelAccum += e.deltaY;
      if (state.wheelAccum < -95) {
        setStage("serpent");
      }
    } else {
      state.wheelAccum = 0;
    }
  }, { passive: true });

  /* ---------------- Organic Pseudo-Random Sequence & Tongue Trigger ---------------- */
  function nextOrganicUnit() {
    // Low-discrepancy irregular sequence (non-periodic, zero Math.random stutter)
    state.organicSeq = (state.organicSeq * 1664525 + 1013904223) >>> 0;
    return (state.organicSeq & 0x00ffffff) / 0x01000000;
  }

  function nextTongueDelayMS() {
    // Irregular resting interval between 4.4s and 10.8s (sometimes paired closer, often calm pauses)
    const u1 = nextOrganicUnit();
    const u2 = nextOrganicUnit();
    const skew = 0.55 * u1 + 0.45 * u2;
    return TONGUE_IDLE_MIN_MS + skew * TONGUE_IDLE_SPAN_MS;
  }

  function triggerTongueFlick(forceDouble) {
    if (prefersReducedMotion) return;
    const now = performance.now();
    if (now >= state.tongueStartMS && now - state.tongueStartMS < state.tongueDurationMS * 0.78) {
      return;
    }
    const useDouble = typeof forceDouble === "boolean" ? forceDouble : nextOrganicUnit() < 0.38;
    state.tongueDouble = useDouble;
    state.tongueDurationMS = useDouble
      ? TONGUE_DOUBLE_MS + Math.round((nextOrganicUnit() - 0.5) * 140)
      : TONGUE_SINGLE_MS + Math.round((nextOrganicUnit() - 0.5) * 120);
    state.tongueAsym = nextOrganicUnit() < 0.5 ? 1 : -1;
    state.tongueStartMS = now;
    state.nextIdleTongueMS = now + nextTongueDelayMS();
  }
  window.__triggerTongueFlick = triggerTongueFlick;

  /* ---------------- Posture & 3-Layer Studio Atmosphere Control ---------------- */
  function setPosture(key, pulseIntensity) {
    const p = POSTURES[key] || POSTURES.emerald;
    state.activePostureKey = key;
    state.irisTarget = p.rgb.slice();
    state.envTarget = p.envReflect.slice();
    if (pulseIntensity) {
      state.threatPulse = Math.min(1.25, state.threatPulse + pulseIntensity);
      triggerTongueFlick(key === "crimson");
      if (key === "crimson" && !prefersReducedMotion) {
        el.heroPulseRing.classList.remove("is-pulsing");
        void el.heroPulseRing.offsetWidth;
        el.heroPulseRing.classList.add("is-pulsing");
      }
    }
    const rootStyle = document.documentElement.style;
    rootStyle.setProperty("--env-bg-tint", p.bgTint);
    rootStyle.setProperty("--halo-primary", p.haloPrimary);
    rootStyle.setProperty("--halo-secondary", p.haloSecondary);
    rootStyle.setProperty("--halo-outer", p.haloOuter);
    rootStyle.setProperty("--rim-veil-core", p.rimVeilCore);
    rootStyle.setProperty("--rim-veil-mid", p.rimVeilMid);
    el.topPostureChip.setAttribute("data-tone", p.tone);
    el.topPostureText.textContent = p.label;

    el.orbBtns.forEach(function (b) {
      const isCurrent = b.getAttribute("data-posture") === key;
      b.classList.toggle("is-current", isCurrent);
      b.classList.toggle("is-selected", !state.liveSyncPosture && isCurrent);
    });
  }

  function triggerLivePostureWave(key, pulseIntensity) {
    if (!state.liveSyncPosture) return;
    setPosture(key, pulseIntensity);
    if (state.autoPostureRevertTimer) clearTimeout(state.autoPostureRevertTimer);
    if (key !== "emerald") {
      state.autoPostureRevertTimer = setTimeout(function () {
        if (state.liveSyncPosture) {
          const hasActiveTrapped = state.trappedPeers.length > 0;
          setPosture(hasActiveTrapped ? "crimson" : "emerald", 0);
        }
      }, 6500);
    }
  }

  el.orbBtns.forEach(function (btn) {
    btn.addEventListener("click", function () {
      state.liveSyncPosture = false;
      el.orbLiveSync.classList.remove("is-synced");
      const key = btn.getAttribute("data-posture") || "emerald";
      setPosture(key, 0.8);
    });
  });

  el.orbLiveSync.addEventListener("click", function () {
    state.liveSyncPosture = true;
    el.orbLiveSync.classList.add("is-synced");
    el.orbBtns.forEach(function (b) { b.classList.remove("is-selected"); });
    setPosture(state.trappedPeers.length > 0 ? "crimson" : "emerald", 0.3);
  });

  /* ---------------- Underline Filter Tab Bar ---------------- */
  function syncTabUnderline() {
    const activeBtn = el.segFilter.querySelector(".tab-btn.is-active");
    if (!activeBtn || !el.slidingPill) return;
    el.slidingPill.style.width = activeBtn.offsetWidth + "px";
    el.slidingPill.style.transform = "translateX(" + activeBtn.offsetLeft + "px)";
  }
  window.addEventListener("resize", syncTabUnderline);
  if (document.fonts && document.fonts.ready) {
    document.fonts.ready.then(syncTabUnderline);
  }
  setTimeout(syncTabUnderline, 60);

  /* ---------------- Shared Calm-Vigilance Kinematics & Anatomical Forked Tongue ---------------- */
  function smoothstepJS(edge0, edge1, x) {
    const t = Math.max(0, Math.min(1, (x - edge0) / (edge1 - edge0)));
    return t * t * (3 - 2 * t);
  }

  // Asymmetric calm reptile breathing (~8.2s cycle: slow inhale, brief poised apex, unhurried exhale, restful pause)
  function evaluateReptileBreath(elapsedSec) {
    const cycleSec = 8.2;
    const u = (elapsedSec % cycleSec) / cycleSec;
    let wave = 0;
    if (u < 0.34) {
      const k = u / 0.34;
      wave = k * k * (3 - 2 * k);
    } else if (u < 0.44) {
      const k = (u - 0.34) / 0.10;
      wave = 1.0 - 0.04 * k;
    } else if (u < 0.85) {
      const k = (u - 0.44) / 0.41;
      wave = 0.96 * (1 - k * k * (3 - 2 * k));
    } else {
      wave = 0;
    }
    // Gentle non-mechanical depth variation across consecutive breaths
    const mod = 0.88 + 0.12 * Math.sin(elapsedSec * 0.19 + 0.7);
    return wave * mod;
  }

  // Responsive isotropic cobra presence zoom (desktop preserved at 1.0, tablet portrait +18%, mobile portrait +36%)
  function resolvePortraitZoom() {
    const w = window.innerWidth;
    const h = window.innerHeight;
    if (h > w) {
      if (w <= 560) return 1.32;
      if (w <= 900) return 1.15;
    }
    return 1.0;
  }

  // Alternating natural periods of complete watchful stillness & occasional slow asymmetric head adjustments
  function updateVigilanceState(dtSec) {
    state.vigilTimerSec -= dtSec;
    if (state.vigilTimerSec > 0) return;

    if (state.vigilPhase === "still") {
      // Transition to a slow, subtle orientation shift (1.9s to 3.3s)
      state.vigilPhase = "shift";
      state.vigilTimerSec = 1.9 + nextOrganicUnit() * 1.4;

      const returnCenter = nextOrganicUnit() < 0.36;
      if (returnCenter) {
        state.idleGoalX = (nextOrganicUnit() - 0.5) * 0.08;
        state.idleGoalY = (nextOrganicUnit() - 0.5) * 0.06;
        state.idleGoalTiltRad = (nextOrganicUnit() - 0.5) * 0.008; // ~0.2 deg near level
        state.idleGoalNeckSway = state.idleGoalX * 0.004;
      } else {
        const dir = state.idleGoalX > 0.04 ? -1 : (state.idleGoalX < -0.04 ? 1 : (nextOrganicUnit() < 0.5 ? 1 : -1));
        const magX = 0.16 + nextOrganicUnit() * 0.22;
        state.idleGoalX = dir * magX;
        state.idleGoalY = (nextOrganicUnit() - 0.54) * 0.18;
        // Restrained 1.0 to 1.8 deg (0.0175 to 0.0314 rad) head inclination
        const tiltDeg = 1.0 + nextOrganicUnit() * 0.8;
        state.idleGoalTiltRad = dir * (tiltDeg * Math.PI / 180);
        state.idleGoalNeckSway = dir * (0.0010 + nextOrganicUnit() * 0.0012);
      }
    } else {
      // Settle into genuine calm watchful stillness (2.8s to 5.4s)
      state.vigilPhase = "still";
      state.vigilTimerSec = 2.8 + nextOrganicUnit() * 2.6;
    }
  }

  // Exact shared inverse math with WebGL fragment shader so mouth, tongue, eyes, skull, hood & neck stay locked 1:1
  function computeSerpentKinematics(ptrX, ptrY, headTiltRad, breathScalar, neckSway, u, v, depth) {
    const groundMask = smoothstepJS(0.84, 0.56, v);
    const tiltMask = smoothstepJS(0.78, 0.36, v);
    const hoodFlank = smoothstepJS(0.11, 0.33, Math.abs(u - 0.5)) * smoothstepJS(0.74, 0.28, v);
    const throatBreath =
      smoothstepJS(0.76, 0.54, v) *
      (1.0 - smoothstepJS(0.47, 0.36, v)) *
      (1.0 - smoothstepJS(0.08, 0.22, Math.abs(u - 0.5)));

    const parallaxX = ptrX * depth * 0.0145 * groundMask + neckSway * depth * tiltMask;
    const parallaxY = ptrY * depth * 0.0105 * groundMask;
    const breathLiftX = (u - 0.5) * (-breathScalar * depth * hoodFlank * 0.0044);
    const breathLiftY = breathScalar * depth * (0.0014 * groundMask + 0.0012 * throatBreath);

    const uPreTilt = u + parallaxX - breathLiftX;
    const vPreTilt = v + parallaxY - breathLiftY;

    const targetAspect = 16.0 / 9.0;
    const invAng = -headTiltRad * tiltMask;
    const relX = (uPreTilt - NECK_PIVOT_U) * targetAspect;
    const relY = vPreTilt - NECK_PIVOT_V;
    const ca = Math.cos(invAng);
    const sa = Math.sin(invAng);
    const rotX = relX * ca - relY * sa;
    const rotY = relX * sa + relY * ca;

    return {
      uScreen: rotX / targetAspect + NECK_PIVOT_U,
      vScreen: rotY + NECK_PIVOT_V
    };
  }

  // Photographic dark-burgundy anatomical forked tongue (single exploratory & occasional brief double-flick)
  function renderForkedTongue(tCtx, cssW, cssH, nowMS) {
    tCtx.clearRect(0, 0, cssW, cssH);
    if (prefersReducedMotion || cssW < 100 || cssH < 100) return;

    if (nowMS >= state.nextIdleTongueMS) {
      triggerTongueFlick();
    }

    const dt = nowMS - state.tongueStartMS;
    if (dt < 0 || dt > state.tongueDurationMS) return;

    const p = dt / state.tongueDurationMS;
    let ext = 0;
    let osc = 0;
    let forkFlex = 1.0;

    if (state.tongueDouble) {
      // Occasional brief double-flick: quick taste -> partial recoil -> fuller taste -> clean withdrawal
      if (p < 0.14) {
        const k = p / 0.14;
        ext = 0.80 * (1 - Math.pow(1 - k, 3));
        osc = Math.sin(k * Math.PI) * 0.25;
        forkFlex = 0.72 + 0.26 * k;
      } else if (p < 0.34) {
        const k = (p - 0.14) / 0.20;
        ext = 0.80 + 0.06 * Math.sin(k * Math.PI * 2.0);
        osc = Math.sin(k * Math.PI * 3.0) * 0.78;
        forkFlex = 0.94 + 0.16 * Math.cos(k * Math.PI * 3.0);
      } else if (p < 0.48) {
        const k = (p - 0.34) / 0.14;
        ext = 0.80 - 0.42 * (k * k * (3 - 2 * k));
        osc = (1 - k) * 0.22;
        forkFlex = 0.74;
      } else if (p < 0.60) {
        const k = (p - 0.48) / 0.12;
        ext = 0.38 + 0.62 * (1 - Math.pow(1 - k, 2.6));
        osc = -Math.sin(k * Math.PI) * 0.32;
        forkFlex = 0.78 + 0.28 * k;
      } else if (p < 0.82) {
        const k = (p - 0.60) / 0.22;
        ext = 0.96 + 0.06 * Math.sin(k * Math.PI * 2.5);
        osc = Math.sin(k * Math.PI * 4.0) * 0.95;
        forkFlex = 0.96 + 0.20 * Math.cos(k * Math.PI * 4.0);
      } else {
        const k = (p - 0.82) / 0.18;
        ext = 0.96 * (1 - Math.pow(k, 2.3));
        osc = Math.sin((1 - k) * Math.PI * 1.5) * 0.18 * ext;
        forkFlex = 0.66 + 0.32 * ext;
      }
    } else {
      // Single calm exploratory flick with smooth organic curvature and natural full retraction
      if (p < 0.22) {
        const k = p / 0.22;
        ext = 1 - Math.pow(1 - k, 3);
        osc = Math.sin(k * Math.PI) * 0.22;
        forkFlex = 0.70 + 0.30 * ext;
      } else if (p < 0.74) {
        const k = (p - 0.22) / 0.52;
        ext = 0.94 + 0.07 * Math.sin(k * Math.PI * 2.4);
        osc = Math.sin(k * Math.PI * 4.5) * 0.88;
        forkFlex = 0.92 + 0.22 * Math.cos(k * Math.PI * 4.5);
      } else {
        const k = (p - 0.74) / 0.26;
        ext = 1 - Math.pow(k, 2.4);
        osc = Math.sin((1 - k) * Math.PI * 1.8) * 0.16 * ext;
        forkFlex = 0.65 + 0.35 * ext;
      }
    }

    if (ext <= 0.015) return;

    const kin = computeSerpentKinematics(
      state.pointerX,
      state.pointerY,
      state.headTiltRad,
      state.breathScalar,
      state.neckSway,
      MOUTH_ANCHOR_U,
      MOUTH_ANCHOR_V,
      MOUTH_ANCHOR_DEPTH
    );

    const targetAspect = 16.0 / 9.0;
    const viewAspect = cssW / Math.max(1, cssH);
    const zoom = state.portraitZoom || 1.0;
    let normX = kin.uScreen;
    let normY = kin.vScreen;
    let unitScale = (cssH * zoom) / 720;

    if (viewAspect > targetAspect) {
      const aspectScale = (viewAspect / targetAspect) / zoom;
      normX = (kin.uScreen - 0.5) / aspectScale + 0.5;
      normY = 1.0 - (1.0 - kin.vScreen) * zoom;
      unitScale = (cssH * zoom) / 720;
    } else {
      const aspectScale = (targetAspect / viewAspect) / zoom;
      normX = (kin.uScreen - 0.5) * zoom + 0.5;
      normY = 1.0 - (1.0 - kin.vScreen) / aspectScale;
      unitScale = (cssW * zoom) / 1280;
    }

    const mx = normX * cssW;
    const my = normY * cssH;
    const asym = state.tongueAsym;

    // +44% proportionate anatomical extension (shaft 44.5, fork 28.5 at 720p reference scale)
    const shaftLen = (44.5 + state.threatPulse * 4.0) * unitScale * ext;
    const forkLen = (28.5 + state.threatPulse * 2.5) * unitScale * Math.pow(ext, 0.86);
    const sWave = Math.sin(p * Math.PI * 3.4) * 2.2 * unitScale * ext * asym;
    const headAimX = (state.pointerX * 7.0 + state.headTiltRad * 46.0) * unitScale;

    // Natural graceful downward-forward curvature out of the rostral arch
    const c1x = mx + headAimX * 0.24 + sWave * 0.50;
    const c1y = my + shaftLen * 0.36;
    const c2x = mx + headAimX * 0.52 - sWave * 0.58 + osc * 2.4 * unitScale * ext * asym;
    const c2y = my + shaftLen * 0.72;

    const splitX = mx + headAimX * 0.66 + osc * 3.4 * unitScale * ext * asym;
    const splitY = my + shaftLen - Math.abs(osc) * 1.8 * unitScale * ext;

    // Natural acute V-fork spread (~34-42 deg total angle) with subtle organic left/right curl asymmetry
    const spread = 12.6 * forkFlex * unitScale * Math.pow(ext, 0.85);
    const tipLift = Math.sin(p * Math.PI) * 1.8 * unitScale * ext;
    const curlY = osc * 2.8 * unitScale * ext * asym;

    const leftTipX = splitX - spread * (1.0 + 0.06 * asym) + osc * 2.4 * unitScale * ext;
    const leftTipY = splitY + forkLen - tipLift + curlY;
    const rightTipX = splitX + spread * (1.0 - 0.06 * asym) + osc * 2.0 * unitScale * ext;
    const rightTipY = splitY + forkLen - tipLift - curlY * 0.75;

    tCtx.save();

    // Recessed dark mouth-aperture cleft shadow (fades cleanly to zero when tongue retracts)
    const cleftAlpha = Math.min(1, ext * 2.6);
    const cleftR = 8.4 * unitScale;
    const cleftGrad = tCtx.createRadialGradient(
      mx, my + 0.6 * unitScale, 0.6 * unitScale,
      mx, my + 0.6 * unitScale, cleftR
    );
    cleftGrad.addColorStop(0.0, "rgba(2, 3, 4, " + (0.94 * cleftAlpha).toFixed(3) + ")");
    cleftGrad.addColorStop(0.55, "rgba(3, 4, 6, " + (0.46 * cleftAlpha).toFixed(3) + ")");
    cleftGrad.addColorStop(1.0, "rgba(3, 4, 6, 0.0)");
    tCtx.fillStyle = cleftGrad;
    tCtx.beginPath();
    tCtx.ellipse(mx, my + 0.5 * unitScale, cleftR * 1.32, cleftR * 0.58, 0, 0, Math.PI * 2);
    tCtx.fill();

    // Clip precisely at the upper rostral margin so the base emerges cleanly from inside the mouth notch
    tCtx.beginPath();
    tCtx.rect(mx - 180 * unitScale, my - 0.6 * unitScale, 360 * unitScale, 260 * unitScale);
    tCtx.clip();

    // Anatomical width profile: muscular base tapering continuously through a sleek acute Y-split to fine tips
    const rootHalfW = 3.85 * unitScale;
    const splitHalfW = 2.05 * unitScale;
    const tineMidHalfW = 0.88 * unitScale;
    const tipHalfW = 0.22 * unitScale;

    function traceAnatomicalTongue(scaleW, shiftX) {
      const rH = rootHalfW * scaleW;
      const sH = splitHalfW * scaleW;
      const tM = tineMidHalfW * scaleW;
      const tT = tipHalfW * scaleW;
      const sx = shiftX || 0;

      // Natural diagonal Y/V control points (tines flow smoothly downward-and-outward, never horizontal)
      const lOutX = splitX + (leftTipX - splitX) * 0.42 - 0.4 * unitScale;
      const lOutY = splitY + (leftTipY - splitY) * 0.56;
      const lInX = splitX + (leftTipX - splitX) * 0.46 + 0.3 * unitScale;
      const lInY = splitY + (leftTipY - splitY) * 0.52;

      const rOutX = splitX + (rightTipX - splitX) * 0.42 + 0.4 * unitScale;
      const rOutY = splitY + (rightTipY - splitY) * 0.56;
      const rInX = splitX + (rightTipX - splitX) * 0.46 - 0.3 * unitScale;
      const rInY = splitY + (rightTipY - splitY) * 0.52;

      // Single continuous closed anatomical silhouette with a natural narrow acute bifurcation cleft
      tCtx.beginPath();
      tCtx.moveTo(mx - rH + sx, my);
      // Left shaft margin tapering smoothly toward split shoulder
      tCtx.bezierCurveTo(
        c1x - rH * 0.86 + sx, c1y,
        c2x - sH * 1.15 + sx, c2y,
        splitX - sH + sx, splitY
      );
      // Left tine outer edge flowing diagonally down-out to delicate curved tip
      tCtx.quadraticCurveTo(lOutX - tM + sx, lOutY, leftTipX - tT + sx, leftTipY);
      tCtx.quadraticCurveTo(leftTipX + sx, leftTipY + tT * 1.4, leftTipX + tT + sx, leftTipY - tT * 0.2);
      // Left tine inner edge rising cleanly to narrow V-saddle
      tCtx.quadraticCurveTo(lInX + tM * 0.72 + sx, lInY, splitX + sx, splitY + 3.4 * unitScale * scaleW);
      // Right tine inner edge descending cleanly to curved tip
      tCtx.quadraticCurveTo(rInX - tM * 0.72 + sx, rInY, rightTipX - tT + sx, rightTipY - tT * 0.2);
      tCtx.quadraticCurveTo(rightTipX + sx, rightTipY + tT * 1.4, rightTipX + tT + sx, rightTipY);
      // Right tine outer edge rising back to split shoulder
      tCtx.quadraticCurveTo(rOutX + tM + sx, rOutY, splitX + sH + sx, splitY);
      // Right shaft margin back into recessed mouth root
      tCtx.bezierCurveTo(
        c2x + sH * 1.15 + sx, c2y,
        c1x + rH * 0.86 + sx, c1y,
        mx + rH + sx, my
      );
      tCtx.closePath();
    }

    // Pass 1: Outer dark oxblood-burgundy body + soft photographic cast shadow onto chin/neck
    const outerGrad = tCtx.createLinearGradient(mx, my, splitX, splitY + forkLen);
    outerGrad.addColorStop(0.0, "rgba(18, 4, 7, 0.99)");
    outerGrad.addColorStop(0.22, "rgba(56, 10, 19, 0.99)");
    outerGrad.addColorStop(0.62, "rgba(92, 18, 32, 0.98)");
    outerGrad.addColorStop(0.86, "rgba(104, 21, 36, 0.97)");
    outerGrad.addColorStop(1.0, "rgba(68, 13, 24, 0.94)");

    tCtx.save();
    tCtx.shadowColor = "rgba(0, 0, 0, 0.78)";
    tCtx.shadowBlur = Math.max(3, 8.0 * unitScale);
    tCtx.shadowOffsetX = 1.4 * unitScale;
    tCtx.shadowOffsetY = 4.6 * unitScale;
    tCtx.fillStyle = outerGrad;
    traceAnatomicalTongue(1.0, 0);
    tCtx.fill();
    tCtx.restore();

    // Pass 2: Cylindrical 3D dorsal muscle volume (offset slightly toward upper-left key light)
    const coreGrad = tCtx.createLinearGradient(mx, my, splitX, splitY + forkLen);
    coreGrad.addColorStop(0.0, "rgba(26, 5, 10, 0.94)");
    coreGrad.addColorStop(0.26, "rgba(84, 15, 28, 0.95)");
    coreGrad.addColorStop(0.64, "rgba(122, 25, 44, 0.92)");
    coreGrad.addColorStop(0.88, "rgba(110, 22, 39, 0.86)");
    coreGrad.addColorStop(1.0, "rgba(74, 14, 26, 0.70)");

    tCtx.fillStyle = coreGrad;
    traceAnatomicalTongue(0.66, -0.32 * unitScale);
    tCtx.fill();

    // Pass 3: Subtle dorsal medial sulcus shadow along upper shaft
    tCtx.strokeStyle = "rgba(18, 3, 7, 0.34)";
    tCtx.lineCap = "round";
    tCtx.lineWidth = Math.max(0.6, 0.8 * unitScale);
    tCtx.beginPath();
    tCtx.moveTo(mx + 0.1 * unitScale, my + 2.4 * unitScale);
    tCtx.bezierCurveTo(c1x + 0.1 * unitScale, c1y, c2x + 0.1 * unitScale, c2y, splitX, splitY + 1.4 * unitScale);
    tCtx.stroke();

    // Pass 4: Restrained wet moisture sheen along upper-left dorsal curvature (photographic glisten, zero neon)
    const specGrad = tCtx.createLinearGradient(mx, my + 4.0 * unitScale, splitX, splitY + forkLen * 0.68);
    specGrad.addColorStop(0.0, "rgba(226, 206, 212, 0.0)");
    specGrad.addColorStop(0.30, "rgba(228, 210, 215, 0.22)");
    specGrad.addColorStop(0.68, "rgba(220, 198, 204, 0.15)");
    specGrad.addColorStop(1.0, "rgba(216, 194, 200, 0.0)");

    tCtx.strokeStyle = specGrad;
    tCtx.lineCap = "round";
    tCtx.lineWidth = Math.max(0.65, 0.78 * unitScale);
    tCtx.beginPath();
    tCtx.moveTo(mx - 0.82 * unitScale, my + 4.5 * unitScale);
    tCtx.bezierCurveTo(
      c1x - 0.68 * unitScale, c1y,
      c2x - 0.50 * unitScale, c2y,
      splitX - 0.32 * unitScale, splitY - 0.2 * unitScale
    );
    tCtx.moveTo(splitX - 0.45 * unitScale, splitY + 0.8 * unitScale);
    tCtx.quadraticCurveTo(
      splitX + (leftTipX - splitX) * 0.42 - 0.5 * unitScale,
      splitY + (leftTipY - splitY) * 0.54,
      splitX + (leftTipX - splitX) * 0.62,
      splitY + (leftTipY - splitY) * 0.62
    );
    tCtx.moveTo(splitX + 0.30 * unitScale, splitY + 0.8 * unitScale);
    tCtx.quadraticCurveTo(
      splitX + (rightTipX - splitX) * 0.42 + 0.3 * unitScale,
      splitY + (rightTipY - splitY) * 0.54,
      splitX + (rightTipX - splitX) * 0.56,
      splitY + (rightTipY - splitY) * 0.56
    );
    tCtx.stroke();

    tCtx.restore();
  }

  /* ---------------- Frame-Time-Independent WebGL 2.5D Cobra Portrait Engine ---------------- */
  function initSerpentWebGL() {
    const canvas = el.serpentCanvas;
    const tongueCanvas = el.tongueCanvas;
    if (!canvas) return;
    const tCtx = tongueCanvas ? tongueCanvas.getContext("2d") : null;

    window.addEventListener("pointermove", function (e) {
      if (prefersReducedMotion || state.stage !== "serpent") return;
      const nx = (e.clientX / Math.max(1, window.innerWidth)) * 2 - 1;
      const ny = (e.clientY / Math.max(1, window.innerHeight)) * 2 - 1;
      state.pointerTargetX = Math.max(-1, Math.min(1, nx));
      state.pointerTargetY = Math.max(-1, Math.min(1, ny));
      state.lastPointerMoveMS = performance.now();
    });

    const gl =
      canvas.getContext("webgl", { alpha: true, premultipliedAlpha: false, antialias: true }) ||
      canvas.getContext("experimental-webgl", { alpha: true, premultipliedAlpha: false });

    const colorImg = new Image();
    const depthImg = new Image();
    let loadedCount = 0;

    if (!gl) {
      const ctx2d = canvas.getContext("2d");
      colorImg.onload = function () {
        canvas.width = colorImg.naturalWidth;
        canvas.height = colorImg.naturalHeight;
        ctx2d.drawImage(colorImg, 0, 0);
        window.__cobraHeroReady = true;
      };
      colorImg.src = "/cobra-cutout.png";
      return;
    }

    const vsSource = `
      attribute vec2 a_pos;
      attribute vec2 a_uv;
      varying vec2 v_uv;
      void main() {
        v_uv = a_uv;
        gl_Position = vec4(a_pos, 0.0, 1.0);
      }
    `;

    const fsSource = `
      precision highp float;
      varying vec2 v_uv;
      uniform sampler2D u_colorTex;
      uniform sampler2D u_depthTex;
      uniform vec2 u_pointer;
      uniform float u_headTilt;
      uniform float u_breath;
      uniform float u_neckSway;
      uniform float u_zoom;
      uniform float u_time;
      uniform vec3 u_irisColor;
      uniform vec3 u_envReflect;
      uniform float u_pulse;
      uniform vec2 u_canvasAspect;

      void main() {
        float targetAspect = 16.0 / 9.0;
        float viewAspect = u_canvasAspect.x / max(1.0, u_canvasAspect.y);
        vec2 uv = v_uv;
        if (viewAspect > targetAspect) {
          float scale = (viewAspect / targetAspect) / max(0.5, u_zoom);
          uv.x = (uv.x - 0.5) * scale + 0.5;
          uv.y = 1.0 - (1.0 - uv.y) / max(0.5, u_zoom);
        } else {
          float scale = (targetAspect / viewAspect) / max(0.5, u_zoom);
          uv.x = (uv.x - 0.5) / max(0.5, u_zoom) + 0.5;
          uv.y = 1.0 - (1.0 - uv.y) * scale;
        }

        if (uv.x < 0.002 || uv.x > 0.998 || uv.y < 0.002 || uv.y > 0.998) {
          gl_FragColor = vec4(0.0);
          return;
        }

        // Restrained 1-2 deg head & upper-neck inclination around pivot (0.50, 0.66); lower coiled base stays grounded
        float tiltMask = smoothstep(0.78, 0.36, uv.y);
        float ang = u_headTilt * tiltMask;
        vec2 rel = vec2((uv.x - 0.5) * targetAspect, uv.y - 0.66);
        float ca = cos(ang);
        float sa = sin(ang);
        vec2 rotRel = vec2(rel.x * ca - rel.y * sa, rel.x * sa + rel.y * ca);
        vec2 tiltedUV = clamp(vec2(rotRel.x / targetAspect + 0.5, rotRel.y + 0.66), vec2(0.002), vec2(0.998));

        float depth = texture2D(u_depthTex, tiltedUV).r;

        // Anatomically locked regions: grounded base (v >= 0.84), rigid skull, subtle synchronized hood & throat breathing
        float groundMask = smoothstep(0.84, 0.56, tiltedUV.y);
        float hoodFlank = smoothstep(0.11, 0.33, abs(tiltedUV.x - 0.5)) * smoothstep(0.74, 0.28, tiltedUV.y);
        float throatBreath =
          smoothstep(0.76, 0.54, tiltedUV.y) *
          (1.0 - smoothstep(0.47, 0.36, tiltedUV.y)) *
          (1.0 - smoothstep(0.08, 0.22, abs(tiltedUV.x - 0.5)));

        vec2 parallax = vec2(
          u_pointer.x * depth * 0.0145 * groundMask + u_neckSway * depth * tiltMask,
          u_pointer.y * depth * 0.0105 * groundMask
        );
        vec2 breathLift = vec2(
          (tiltedUV.x - 0.5) * (-u_breath * depth * hoodFlank * 0.0044),
          u_breath * depth * (0.0014 * groundMask + 0.0012 * throatBreath)
        );

        vec2 dispUV = clamp(tiltedUV - parallax + breathLift, vec2(0.002), vec2(0.998));
        vec4 base = texture2D(u_colorTex, dispUV);

        if (base.a < 0.005) {
          gl_FragColor = vec4(0.0);
          return;
        }

        // Studio physical lighting: subtle upper-left side key, controlled edge reflection, grounded contact occlusion
        float eps = 0.004;
        float dR = texture2D(u_depthTex, clamp(dispUV + vec2(eps, 0.0), 0.0, 1.0)).r;
        float dL = texture2D(u_depthTex, clamp(dispUV - vec2(eps, 0.0), 0.0, 1.0)).r;
        float dD = texture2D(u_depthTex, clamp(dispUV + vec2(0.0, eps), 0.0, 1.0)).r;
        float dU = texture2D(u_depthTex, clamp(dispUV - vec2(0.0, eps), 0.0, 1.0)).r;
        vec3 normal = normalize(vec3((dL - dR) * 3.4, (dU - dD) * 3.4, 1.0));

        // Asymmetric studio upper-left side key highlight on convex obsidian scales
        vec3 keyLightDir = normalize(vec3(
          -0.30 + u_pointer.x * 0.24,
          -0.44 + u_pointer.y * 0.16,
          0.84
        ));
        float spec = pow(max(dot(normal, keyLightDir), 0.0), 26.0) * depth;
        float sideDiff = max(dot(normal, normalize(vec3(-0.78, -0.22, 0.58))), 0.0) * smoothstep(0.18, 0.72, depth);
        vec3 rgb = base.rgb
          + vec3(0.76, 0.86, 0.85) * (spec * 0.072)
          + mix(vec3(0.68, 0.82, 0.80), u_envReflect, 0.55) * (sideDiff * 0.028);

        // Controlled asymmetric edge reflection separating the dark flared hood from deep petroleum atmosphere
        float fresnel = pow(1.0 - clamp(normal.z, 0.0, 1.0), 2.35);
        float rimSideBias = 0.72 + 0.28 * clamp(-normal.x * 0.9 + 0.35, 0.0, 1.0);
        float edgeMask = smoothstep(0.06, 0.36, depth) * (1.0 - smoothstep(0.48, 0.84, depth));
        rgb += u_envReflect * (fresnel * 0.18 * rimSideBias + edgeMask * (0.056 + u_pulse * 0.065));

        // Realistic grounding contact shadow along the lower coiled base
        float groundOcc = 1.0 - smoothstep(0.84, 0.99, dispUV.y) * 0.32;
        rgb *= groundOcc;

        // Isolated emerald/threat-reactive iris shader preserving white specular catchlights
        float headRegion =
          smoothstep(0.37, 0.41, dispUV.x) * (1.0 - smoothstep(0.59, 0.63, dispUV.x)) *
          smoothstep(0.22, 0.27, dispUV.y) * (1.0 - smoothstep(0.42, 0.47, dispUV.y));

        float greenDom = base.g - max(base.r, base.b);
        float irisMask = headRegion * smoothstep(0.028, 0.115, greenDom);
        float catchlight = smoothstep(0.68, 0.94, min(base.r, min(base.g, base.b)));

        if (irisMask > 0.001) {
          float lum = max(base.g, 0.12);
          vec3 glowingIris = u_irisColor * (lum * (1.36 + u_pulse * 0.64));
          vec3 targetEye = mix(glowingIris, vec3(1.0), catchlight * 0.92);
          rgb = mix(rgb, targetEye, irisMask);
        }

        gl_FragColor = vec4(clamp(rgb, 0.0, 1.0), base.a);
      }
    `;

    function compile(type, src) {
      const sh = gl.createShader(type);
      gl.shaderSource(sh, src);
      gl.compileShader(sh);
      if (!gl.getShaderParameter(sh, gl.COMPILE_STATUS)) {
        gl.deleteShader(sh);
        return null;
      }
      return sh;
    }

    const vs = compile(gl.VERTEX_SHADER, vsSource);
    const fs = compile(gl.FRAGMENT_SHADER, fsSource);
    if (!vs || !fs) return;

    const prog = gl.createProgram();
    gl.attachShader(prog, vs);
    gl.attachShader(prog, fs);
    gl.linkProgram(prog);
    if (!gl.getProgramParameter(prog, gl.LINK_STATUS)) return;
    gl.useProgram(prog);

    const quad = new Float32Array([
      -1, -1, 0, 1,
       1, -1, 1, 1,
      -1,  1, 0, 0,
      -1,  1, 0, 0,
       1, -1, 1, 1,
       1,  1, 1, 0
    ]);
    const buf = gl.createBuffer();
    gl.bindBuffer(gl.ARRAY_BUFFER, buf);
    gl.bufferData(gl.ARRAY_BUFFER, quad, gl.STATIC_DRAW);

    const aPos = gl.getAttribLocation(prog, "a_pos");
    const aUv = gl.getAttribLocation(prog, "a_uv");
    gl.enableVertexAttribArray(aPos);
    gl.vertexAttribPointer(aPos, 2, gl.FLOAT, false, 16, 0);
    gl.enableVertexAttribArray(aUv);
    gl.vertexAttribPointer(aUv, 2, gl.FLOAT, false, 16, 8);

    const uColorTex = gl.getUniformLocation(prog, "u_colorTex");
    const uDepthTex = gl.getUniformLocation(prog, "u_depthTex");
    const uPointer = gl.getUniformLocation(prog, "u_pointer");
    const uHeadTilt = gl.getUniformLocation(prog, "u_headTilt");
    const uBreath = gl.getUniformLocation(prog, "u_breath");
    const uNeckSway = gl.getUniformLocation(prog, "u_neckSway");
    const uZoom = gl.getUniformLocation(prog, "u_zoom");
    const uTime = gl.getUniformLocation(prog, "u_time");
    const uIrisColor = gl.getUniformLocation(prog, "u_irisColor");
    const uEnvReflect = gl.getUniformLocation(prog, "u_envReflect");
    const uPulse = gl.getUniformLocation(prog, "u_pulse");
    const uAspect = gl.getUniformLocation(prog, "u_canvasAspect");

    function createTex(unit, img) {
      gl.activeTexture(gl.TEXTURE0 + unit);
      const tex = gl.createTexture();
      gl.bindTexture(gl.TEXTURE_2D, tex);
      gl.pixelStorei(gl.UNPACK_PREMULTIPLY_ALPHA_WEBGL, false);
      gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_S, gl.CLAMP_TO_EDGE);
      gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_T, gl.CLAMP_TO_EDGE);
      gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MIN_FILTER, gl.LINEAR);
      gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MAG_FILTER, gl.LINEAR);
      gl.texImage2D(gl.TEXTURE_2D, 0, gl.RGBA, gl.RGBA, gl.UNSIGNED_BYTE, img);
      return tex;
    }

    function syncStageSizes() {
      const rect = canvas.getBoundingClientRect();
      const dpr = Math.min(window.devicePixelRatio || 1, 2);
      const cssW = Math.max(280, rect.width);
      const cssH = Math.max(200, rect.height);
      const w = Math.round(cssW * dpr);
      const h = Math.round(cssH * dpr);
      if (canvas.width !== w || canvas.height !== h) {
        canvas.width = w;
        canvas.height = h;
      }
      gl.viewport(0, 0, canvas.width, canvas.height);

      if (tongueCanvas && tCtx) {
        if (tongueCanvas.width !== w || tongueCanvas.height !== h) {
          tongueCanvas.width = w;
          tongueCanvas.height = h;
          tCtx.setTransform(dpr, 0, 0, dpr, 0, 0);
        }
      }
      return { cssW: cssW, cssH: cssH };
    }

    let rafID = 0;
    let lastFrameMS = performance.now();
    let fpsSampleStart = performance.now();
    let fpsSampleFrames = 0;
    let assetsReady = false;

    function drawFrame(now) {
      rafID = 0;
      if (document.hidden || state.stage !== "serpent") {
        window.__cobraPerf.running = false;
        return;
      }

      const rawDtMS = now - lastFrameMS;
      lastFrameMS = now;
      const dtSec = Math.min(0.05, Math.max(0.001, rawDtMS * 0.001));
      if (!prefersReducedMotion) {
        state.animTimeSec += dtSec;
      }

      const dims = syncStageSizes();
      const elapsedSec = prefersReducedMotion ? 0 : state.animTimeSec;
      state.portraitZoom = resolvePortraitZoom();

      // True frame-time-independent exponential damping
      const damp = function (lambda) {
        return prefersReducedMotion ? 1.0 : 1 - Math.exp(-lambda * dtSec);
      };

      // Update calm-vigilance state machine & slow asymmetric breathing
      if (!prefersReducedMotion) {
        updateVigilanceState(dtSec);
        state.breathScalar = evaluateReptileBreath(elapsedSec);
      } else {
        state.breathScalar = 0;
      }

      const isPointerIdle = now - state.lastPointerMoveMS > POINTER_IDLE_AFTER_MS;
      const targetIdleBlend = prefersReducedMotion ? 1.0 : (isPointerIdle ? 1.0 : 0.0);
      state.idleBlend += (targetIdleBlend - state.idleBlend) * damp(1.25);

      // Restrained cursor presence vs calm stationary vigilance goals (holds genuinely still during "still" phase)
      const cursorGoalX = state.pointerTargetX * 0.48;
      const cursorGoalY = state.pointerTargetY * 0.36;
      const goalX = cursorGoalX * (1 - state.idleBlend) + state.idleGoalX * state.idleBlend;
      const goalY = cursorGoalY * (1 - state.idleBlend) + state.idleGoalY * state.idleBlend;

      // Calm weighty smoothing: slower during watchful stillness/shift, responsive yet restrained on pointer
      const motionLambda = state.idleBlend > 0.5 ? 1.35 : 2.55;
      const ptrAlpha = damp(motionLambda);
      state.pointerX += (goalX - state.pointerX) * ptrAlpha;
      state.pointerY += (goalY - state.pointerY) * ptrAlpha;

      // Restrained ~1-2 deg head inclination (max 1.8 deg idle, 1.55 deg pointer) + subtle neck adjustment
      const cursorTilt = state.pointerX * 0.027;
      const targetTilt = prefersReducedMotion ? 0 : (cursorTilt * (1 - state.idleBlend) + state.idleGoalTiltRad * state.idleBlend);
      state.headTiltRad += (targetTilt - state.headTiltRad) * damp(state.idleBlend > 0.5 ? 1.25 : 2.2);

      const targetNeck = prefersReducedMotion ? 0 : ((state.pointerX * 0.0018) * (1 - state.idleBlend) + state.idleGoalNeckSway * state.idleBlend);
      state.neckSway += (targetNeck - state.neckSway) * damp(1.3);

      const colorAlpha = damp(3.6);
      for (let c = 0; c < 3; c++) {
        state.irisCurrent[c] += (state.irisTarget[c] - state.irisCurrent[c]) * colorAlpha;
        state.envCurrent[c] += (state.envTarget[c] - state.envCurrent[c]) * colorAlpha;
      }
      state.threatPulse *= Math.exp(-2.2 * dtSec);
      if (state.threatPulse < 0.004) state.threatPulse = 0;

      if (el.heroWordmarkWrap && !prefersReducedMotion) {
        const wx = (-state.pointerX * 2.6).toFixed(2);
        const wy = (-state.pointerY * 1.4).toFixed(2);
        el.heroWordmarkWrap.style.transform = "translate3d(" + wx + "px, " + wy + "px, 0)";
      }

      gl.clearColor(0, 0, 0, 0);
      gl.clear(gl.COLOR_BUFFER_BIT);

      gl.uniform2f(uPointer, state.pointerX, state.pointerY);
      gl.uniform1f(uHeadTilt, state.headTiltRad);
      gl.uniform1f(uBreath, state.breathScalar);
      gl.uniform1f(uNeckSway, state.neckSway);
      gl.uniform1f(uZoom, state.portraitZoom);
      gl.uniform1f(uTime, elapsedSec);
      gl.uniform3f(uIrisColor, state.irisCurrent[0], state.irisCurrent[1], state.irisCurrent[2]);
      gl.uniform3f(uEnvReflect, state.envCurrent[0], state.envCurrent[1], state.envCurrent[2]);
      gl.uniform1f(uPulse, state.threatPulse);
      gl.uniform2f(uAspect, canvas.width, canvas.height);

      gl.drawArrays(gl.TRIANGLES, 0, 6);

      if (tCtx) {
        renderForkedTongue(tCtx, dims.cssW, dims.cssH, now);
      }

      window.__serpentState = {
        phase: state.vigilPhase,
        breath: Number(state.breathScalar.toFixed(3)),
        tiltDeg: Number((state.headTiltRad * 180 / Math.PI).toFixed(2)),
        zoom: state.portraitZoom,
        posture: state.activePostureKey
      };

      // Update observed FPS telemetry
      fpsSampleFrames++;
      window.__cobraPerf.frameCount++;
      const sampleSpan = now - fpsSampleStart;
      if (sampleSpan >= 500) {
        window.__cobraPerf.fps = Math.round((fpsSampleFrames * 1000) / sampleSpan);
        window.__cobraPerf.avgFrameMS = Number((sampleSpan / fpsSampleFrames).toFixed(2));
        fpsSampleStart = now;
        fpsSampleFrames = 0;
      }

      if (!prefersReducedMotion) {
        rafID = requestAnimationFrame(drawFrame);
      }
    }

    syncHeroAnimationLoop = function () {
      if (!assetsReady) return;
      const shouldRun = !document.hidden && state.stage === "serpent";
      if (shouldRun) {
        window.__cobraPerf.running = !prefersReducedMotion;
        if (!rafID) {
          lastFrameMS = performance.now();
          fpsSampleStart = lastFrameMS;
          fpsSampleFrames = 0;
          rafID = requestAnimationFrame(drawFrame);
        }
      } else {
        window.__cobraPerf.running = false;
        if (rafID) {
          cancelAnimationFrame(rafID);
          rafID = 0;
        }
      }
    };

    document.addEventListener("visibilitychange", syncHeroAnimationLoop);
    window.addEventListener("resize", function () {
      if (assetsReady && state.stage === "serpent" && prefersReducedMotion) {
        drawFrame(performance.now());
      }
    });

    function startLoop() {
      createTex(0, colorImg);
      createTex(1, depthImg);
      gl.uniform1i(uColorTex, 0);
      gl.uniform1i(uDepthTex, 1);
      gl.enable(gl.BLEND);
      gl.blendFunc(gl.SRC_ALPHA, gl.ONE_MINUS_SRC_ALPHA);
      assetsReady = true;
      window.__cobraHeroReady = true;
      syncHeroAnimationLoop();
    }

    function onAssetLoad() {
      loadedCount++;
      if (loadedCount === 2) startLoop();
    }
    colorImg.onload = onAssetLoad;
    depthImg.onload = onAssetLoad;
    colorImg.src = "/cobra-cutout.png";
    depthImg.src = "/cobra-depth.png";
  }
  initSerpentWebGL();

  /* ---------------- Precision Traffic Bifurcation Chart (Real Data Only) ---------------- */
  const sgCtx = el.streamCanvas.getContext("2d");
  let sgW = 800;
  let sgH = 248;
  const CHART_PAD = { left: 48, right: 16, top: 24, bottom: 30 };

  function resizeStreamgraph() {
    const rect = el.streamCanvas.getBoundingClientRect();
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    sgW = Math.max(260, rect.width || 800);
    sgH = 248;
    el.streamCanvas.width = Math.round(sgW * dpr);
    el.streamCanvas.height = Math.round(sgH * dpr);
    sgCtx.setTransform(dpr, 0, 0, dpr, 0, 0);
  }
  window.addEventListener("resize", function () {
    resizeStreamgraph();
    renderStreamgraph();
  });
  if (typeof ResizeObserver !== "undefined" && el.streamStage) {
    const ro = new ResizeObserver(function () {
      if (state.stage === "deck") {
        resizeStreamgraph();
        renderStreamgraph();
      }
    });
    ro.observe(el.streamStage);
  }
  resizeStreamgraph();

  function formatHHMMSS(epochMS) {
    const d = new Date(epochMS);
    if (Number.isNaN(d.getTime())) return "--:--:--";
    return d.toISOString().slice(11, 19);
  }

  function formatAxisNumber(v) {
    if (v >= 1000) return (v / 1000).toFixed(1) + "k";
    if (v >= 10 || Math.abs(v - Math.round(v)) < 0.05) return String(Math.round(v));
    return v.toFixed(1);
  }

  function niceCeiling(rawMax) {
    if (rawMax <= 0) return 4;
    if (rawMax <= 4) return 4;
    const exp = Math.pow(10, Math.floor(Math.log10(rawMax)));
    const frac = rawMax / exp;
    let nice = 10;
    if (frac <= 1.2) nice = 1.2;
    else if (frac <= 1.5) nice = 1.5;
    else if (frac <= 2) nice = 2;
    else if (frac <= 3) nice = 3;
    else if (frac <= 4) nice = 4;
    else if (frac <= 5) nice = 5;
    else if (frac <= 8) nice = 8;
    return Math.ceil(nice * exp);
  }

  function scaleNormalize(val, maxVal) {
    const clamped = Math.max(0, val);
    if (state.chartScale === "sqrt") {
      return Math.min(1, Math.sqrt(clamped) / Math.sqrt(Math.max(1, maxVal)));
    }
    return Math.min(1, clamped / Math.max(1, maxVal));
  }

  // Fritsch-Carlson monotone cubic Hermite interpolation (never overshoots below 0 or exaggerates peaks)
  function computeMonotoneTangents(pts) {
    const n = pts.length;
    const m = new Array(n).fill(0);
    if (n < 2) return m;
    const d = new Array(n - 1);
    for (let i = 0; i < n - 1; i++) {
      const dx = pts[i + 1].x - pts[i].x;
      d[i] = dx > 0 ? (pts[i + 1].y - pts[i].y) / dx : 0;
    }
    m[0] = d[0];
    m[n - 1] = d[n - 2];
    for (let i = 1; i < n - 1; i++) {
      if (d[i - 1] * d[i] <= 0) {
        m[i] = 0;
      } else {
        m[i] = (d[i - 1] + d[i]) * 0.5;
      }
    }
    for (let i = 0; i < n - 1; i++) {
      if (Math.abs(d[i]) < 1e-6) {
        m[i] = 0;
        m[i + 1] = 0;
      } else {
        const a = m[i] / d[i];
        const b = m[i + 1] / d[i];
        const h = Math.hypot(a, b);
        if (h > 3) {
          const t = 3 / h;
          m[i] = t * a * d[i];
          m[i + 1] = t * b * d[i];
        }
      }
    }
    return m;
  }

  function drawMonotoneSeries(ctx, series, maxVal, strokeStyle, topGrad, botGrad, plotW, plotH) {
    const n = series.length;
    if (n < 2) return [];
    const stepX = plotW / (n - 1);
    const baseLineY = CHART_PAD.top + plotH;

    const pts = series.map(function (v, idx) {
      const norm = scaleNormalize(v, maxVal);
      return {
        x: CHART_PAD.left + idx * stepX,
        y: baseLineY - norm * plotH,
        val: v
      };
    });

    const tangents = computeMonotoneTangents(pts);

    ctx.save();
    ctx.beginPath();
    ctx.moveTo(pts[0].x, pts[0].y);
    for (let i = 0; i < n - 1; i++) {
      const p0 = pts[i];
      const p1 = pts[i + 1];
      const dx = (p1.x - p0.x) / 3;
      const cp1x = p0.x + dx;
      const cp1y = Math.min(baseLineY, Math.max(CHART_PAD.top, p0.y + tangents[i] * dx));
      const cp2x = p1.x - dx;
      const cp2y = Math.min(baseLineY, Math.max(CHART_PAD.top, p1.y - tangents[i + 1] * dx));
      ctx.bezierCurveTo(cp1x, cp1y, cp2x, cp2y, p1.x, p1.y);
    }

    ctx.strokeStyle = strokeStyle;
    ctx.lineWidth = 1.8;
    ctx.lineJoin = "round";
    ctx.stroke();

    ctx.lineTo(pts[n - 1].x, baseLineY);
    ctx.lineTo(pts[0].x, baseLineY);
    ctx.closePath();

    const grad = ctx.createLinearGradient(0, CHART_PAD.top, 0, baseLineY);
    grad.addColorStop(0, topGrad);
    grad.addColorStop(1, botGrad);
    ctx.fillStyle = grad;
    ctx.fill();
    ctx.restore();

    return pts;
  }

  function updateChartTooltip(idx, cleanPts, trapPts) {
    if (idx < 0 || idx >= BINS || !cleanPts.length || !trapPts.length) {
      el.chartTooltip.hidden = true;
      return;
    }

    const ts = formatHHMMSS(state.histTimestamps[idx]);
    const cleanVal = state.histClean[idx];
    const trapVal = state.histTrap[idx];

    el.chartTooltip.replaceChildren();

    const tHead = document.createElement("div");
    tHead.className = "tooltip-time";
    tHead.textContent = ts + " UTC";
    el.chartTooltip.appendChild(tHead);

    function makeRow(dotCls, labelText, valNum) {
      const row = document.createElement("div");
      row.className = "tooltip-row";
      const left = document.createElement("span");
      left.className = "tooltip-row-label";
      const dot = document.createElement("i");
      dot.className = "status-dot " + dotCls;
      const lbl = document.createElement("span");
      lbl.textContent = labelText;
      left.append(dot, lbl);
      const val = document.createElement("strong");
      val.textContent = formatAxisNumber(valNum) + " req/s";
      row.append(left, val);
      return row;
    }

    el.chartTooltip.appendChild(makeRow("dot-healthy", "Clean origin", cleanVal));
    el.chartTooltip.appendChild(makeRow("dot-critical", "Intercepted", trapVal));

    el.chartTooltip.hidden = false;
    const anchorX = cleanPts[idx].x;
    const tipW = el.chartTooltip.offsetWidth || 184;
    let leftPx = anchorX + 12;
    if (leftPx + tipW > sgW - 8) {
      leftPx = Math.max(CHART_PAD.left + 4, anchorX - tipW - 12);
    }
    el.chartTooltip.style.left = Math.round(leftPx) + "px";
  }

  function renderStreamgraph() {
    sgCtx.clearRect(0, 0, sgW, sgH);

    const plotW = Math.max(120, sgW - CHART_PAD.left - CHART_PAD.right);
    const plotH = Math.max(80, sgH - CHART_PAD.top - CHART_PAD.bottom);
    const baseLineY = CHART_PAD.top + plotH;

    let rawMax = 0;
    let peakVal = 0;
    let peakIdx = -1;
    let peakColor = "#F87171";

    for (let i = 0; i < BINS; i++) {
      const cVal = state.histClean[i];
      const tVal = state.histTrap[i];
      if (cVal > rawMax) rawMax = cVal;
      if (tVal > rawMax) rawMax = tVal;
      if (tVal > peakVal) {
        peakVal = tVal;
        peakIdx = i;
        peakColor = "#F87171";
      }
      if (cVal > peakVal) {
        peakVal = cVal;
        peakIdx = i;
        peakColor = "#34D399";
      }
    }

    const maxVal = niceCeiling(rawMax);
    const tickRatios = [0, 0.25, 0.5, 0.75, 1];

    // Horizontal grid lines & Y-axis numeric ticks
    sgCtx.save();
    sgCtx.font = "400 11px 'JetBrains Mono', monospace";
    sgCtx.textAlign = "right";
    sgCtx.textBaseline = "middle";

    for (let g = 0; g < tickRatios.length; g++) {
      const ratio = tickRatios[g];
      const gy = Math.round(baseLineY - ratio * plotH) + 0.5;
      sgCtx.strokeStyle = g === 0 ? "rgba(255, 255, 255, 0.12)" : "rgba(255, 255, 255, 0.055)";
      sgCtx.lineWidth = 1;
      sgCtx.beginPath();
      sgCtx.moveTo(CHART_PAD.left, gy);
      sgCtx.lineTo(CHART_PAD.left + plotW, gy);
      sgCtx.stroke();

      const tickValue = state.chartScale === "sqrt" ? maxVal * ratio * ratio : maxVal * ratio;
      sgCtx.fillStyle = "#9298A5";
      sgCtx.fillText(formatAxisNumber(tickValue), CHART_PAD.left - 8, gy);
    }

    // Explicit measurement unit & active scale label at top-left
    sgCtx.textAlign = "left";
    sgCtx.textBaseline = "top";
    sgCtx.fillStyle = "#9298A5";
    sgCtx.font = "500 11px 'JetBrains Mono', monospace";
    const scaleTag = state.chartScale === "sqrt" ? "req/s (sqrt scale)" : "req/s (linear)";
    sgCtx.fillText(scaleTag, CHART_PAD.left, 4);
    sgCtx.restore();

    const cleanPts = drawMonotoneSeries(
      sgCtx,
      state.histClean,
      maxVal,
      "#34D399",
      "rgba(52, 211, 153, 0.16)",
      "rgba(52, 211, 153, 0.0)",
      plotW,
      plotH
    );
    const trapPts = drawMonotoneSeries(
      sgCtx,
      state.histTrap,
      maxVal,
      "#F87171",
      "rgba(248, 113, 113, 0.20)",
      "rgba(248, 113, 113, 0.0)",
      plotW,
      plotH
    );

    // Graceful empty zero-traffic notice (never invent synthetic waves)
    if (rawMax === 0) {
      sgCtx.save();
      sgCtx.fillStyle = "#9298A5";
      sgCtx.font = "400 12.5px 'Inter', sans-serif";
      sgCtx.textAlign = "center";
      sgCtx.textBaseline = "middle";
      sgCtx.fillText("No requests sampled in current 60-second window", CHART_PAD.left + plotW * 0.5, CHART_PAD.top + plotH * 0.48);
      sgCtx.restore();
    } else if (peakIdx >= 0 && state.chartHoverIdx < 0) {
      // Subtle peak annotation marker
      const pt = peakColor === "#F87171" ? trapPts[peakIdx] : cleanPts[peakIdx];
      if (pt) {
        sgCtx.save();
        sgCtx.fillStyle = peakColor;
        sgCtx.beginPath();
        sgCtx.arc(pt.x, pt.y, 3.2, 0, Math.PI * 2);
        sgCtx.fill();

        const label = "Peak " + formatAxisNumber(peakVal) + " req/s";
        sgCtx.font = "500 11px 'JetBrains Mono', monospace";
        const tw = sgCtx.measureText(label).width;
        let lx = pt.x + 8;
        if (lx + tw > CHART_PAD.left + plotW - 4) {
          lx = pt.x - tw - 8;
        }
        const ly = Math.max(CHART_PAD.top + 8, pt.y - 6);
        sgCtx.fillStyle = "#DCE3EB";
        sgCtx.textAlign = "left";
        sgCtx.textBaseline = "middle";
        sgCtx.fillText(label, lx, ly);
        sgCtx.restore();
      }
    }

    // Readable X-axis UTC timestamps
    sgCtx.save();
    sgCtx.fillStyle = "#9298A5";
    sgCtx.font = "400 11px 'JetBrains Mono', monospace";
    sgCtx.textBaseline = "bottom";
    const xTicks = sgW < 520 ? [0, 30, BINS - 1] : [0, 15, 30, 45, BINS - 1];
    xTicks.forEach(function (idx, pos) {
      const tx = CHART_PAD.left + (idx / (BINS - 1)) * plotW;
      if (pos === 0) sgCtx.textAlign = "left";
      else if (pos === xTicks.length - 1) sgCtx.textAlign = "right";
      else sgCtx.textAlign = "center";
      sgCtx.fillText(formatHHMMSS(state.histTimestamps[idx]), tx, sgH - 6);
    });
    sgCtx.restore();

    // Interactive inspection crosshair & hovered data-point rings
    if (state.chartHoverIdx >= 0 && state.chartHoverIdx < BINS && cleanPts.length) {
      const idx = state.chartHoverIdx;
      const hx = Math.round(cleanPts[idx].x) + 0.5;
      sgCtx.save();
      sgCtx.strokeStyle = "rgba(220, 227, 235, 0.28)";
      sgCtx.lineWidth = 1;
      sgCtx.setLineDash([3, 3]);
      sgCtx.beginPath();
      sgCtx.moveTo(hx, CHART_PAD.top);
      sgCtx.lineTo(hx, baseLineY);
      sgCtx.stroke();
      sgCtx.setLineDash([]);

      [
        { pt: cleanPts[idx], color: "#34D399" },
        { pt: trapPts[idx], color: "#F87171" }
      ].forEach(function (item) {
        sgCtx.fillStyle = "#0D1015";
        sgCtx.beginPath();
        sgCtx.arc(item.pt.x, item.pt.y, 4.5, 0, Math.PI * 2);
        sgCtx.fill();
        sgCtx.strokeStyle = item.color;
        sgCtx.lineWidth = 2;
        sgCtx.stroke();
      });
      sgCtx.restore();
      updateChartTooltip(idx, cleanPts, trapPts);
    } else {
      el.chartTooltip.hidden = true;
    }
  }
  renderStreamgraph();

  // Interactive chart hover & keyboard navigation
  el.streamCanvas.addEventListener("pointermove", function (e) {
    const rect = el.streamCanvas.getBoundingClientRect();
    const x = e.clientX - rect.left;
    const plotW = Math.max(120, sgW - CHART_PAD.left - CHART_PAD.right);
    const ratio = (x - CHART_PAD.left) / plotW;
    if (ratio < -0.02 || ratio > 1.02) {
      state.chartHoverIdx = -1;
    } else {
      state.chartHoverIdx = Math.max(0, Math.min(BINS - 1, Math.round(ratio * (BINS - 1))));
    }
    renderStreamgraph();
  });

  el.streamCanvas.addEventListener("pointerleave", function () {
    state.chartHoverIdx = -1;
    renderStreamgraph();
  });

  el.streamCanvas.addEventListener("keydown", function (e) {
    if (e.key === "ArrowLeft") {
      e.preventDefault();
      state.chartHoverIdx = state.chartHoverIdx < 0 ? BINS - 1 : Math.max(0, state.chartHoverIdx - 1);
      renderStreamgraph();
    } else if (e.key === "ArrowRight") {
      e.preventDefault();
      state.chartHoverIdx = state.chartHoverIdx < 0 ? 0 : Math.min(BINS - 1, state.chartHoverIdx + 1);
      renderStreamgraph();
    } else if (e.key === "Escape") {
      state.chartHoverIdx = -1;
      renderStreamgraph();
    }
  });

  function setChartScale(nextScale) {
    state.chartScale = nextScale === "sqrt" ? "sqrt" : "linear";
    const isLinear = state.chartScale === "linear";
    el.scaleLinearBtn.classList.toggle("is-active", isLinear);
    el.scaleLinearBtn.setAttribute("aria-pressed", String(isLinear));
    el.scaleSqrtBtn.classList.toggle("is-active", !isLinear);
    el.scaleSqrtBtn.setAttribute("aria-pressed", String(!isLinear));
    renderStreamgraph();
  }
  el.scaleLinearBtn.addEventListener("click", function () { setChartScale("linear"); });
  el.scaleSqrtBtn.addEventListener("click", function () { setChartScale("sqrt"); });

  /* ---------------- Stable Tabular Odometers & Genuine Historical Sparklines ---------------- */
  const odos = new Map();

  function animateOdometer(node, targetValue, formatter) {
    if (!node) return;
    if (prefersReducedMotion || state.paused) {
      odos.set(node, { cur: targetValue, target: targetValue });
      node.textContent = formatter(targetValue);
      return;
    }
    let rec = odos.get(node);
    if (!rec) {
      rec = { cur: 0, target: 0, raf: 0 };
      odos.set(node, rec);
    }
    if (rec.target === targetValue) return;
    const from = rec.cur;
    rec.target = targetValue;
    const t0 = performance.now();
    const dur = 360;
    if (rec.raf) cancelAnimationFrame(rec.raf);

    function tick(now) {
      const p = Math.min(1, (now - t0) / dur);
      const eased = 1 - Math.pow(1 - p, 3);
      rec.cur = from + (targetValue - from) * eased;
      node.textContent = formatter(rec.cur);
      if (p < 1) {
        rec.raf = requestAnimationFrame(tick);
      } else {
        rec.cur = targetValue;
        node.textContent = formatter(targetValue);
      }
    }
    rec.raf = requestAnimationFrame(tick);
  }

  const fmtInt = (v) => Math.round(v).toLocaleString("en-US");
  const fmtSecNum = (v) => Number(v).toFixed(2);

  function countNonZero(arr) {
    let c = 0;
    for (let i = 0; i < arr.length; i++) {
      if (arr[i] > 0) c++;
    }
    return c;
  }

  function updateConditionalSpark(svgNode, lineNode, areaNode, arr) {
    if (!svgNode || !lineNode || !areaNode) return;
    // Show historical sparkline ONLY when >= 2 genuine non-zero sampled points exist (no flat decorative lines)
    if (countNonZero(arr) < 2) {
      svgNode.classList.add("is-empty");
      return;
    }
    svgNode.classList.remove("is-empty");

    const w = 220;
    const h = 26;
    let max = 1;
    for (let i = 0; i < arr.length; i++) {
      if (arr[i] > max) max = arr[i];
    }
    const stepX = w / Math.max(1, arr.length - 1);
    let line = "";
    for (let i = 0; i < arr.length; i++) {
      const x = (i * stepX).toFixed(1);
      const y = (h - 2 - (arr[i] / max) * (h - 5)).toFixed(1);
      line += (i === 0 ? "M" : " L") + x + "," + y;
    }
    lineNode.setAttribute("d", line);
    areaNode.setAttribute("d", line + " L" + w + "," + h + " L0," + h + " Z");
  }

  function renderMicroSparks() {
    updateConditionalSpark(el.kpiSparkTrap, el.spTrapLine, el.spTrapArea, state.histTrap.slice(-36));
    updateConditionalSpark(el.kpiSparkTime, el.spTimeLine, el.spTimeArea, state.histTime);
    updateConditionalSpark(el.kpiSparkPow, el.spPowLine, el.spPowArea, state.histPow);
    updateConditionalSpark(el.kpiSparkVenom, el.spVenomLine, el.spVenomArea, state.histVenom);
  }
  renderMicroSparks();

  // Honest 1-second rolling telemetry sampler (zero ambient synthetic noise)
  setInterval(function () {
    if (state.paused) return;
    const nowMS = Date.now();
    const push = (arr, v, cap) => {
      arr.push(v);
      if (arr.length > cap) arr.shift();
    };

    const sampledClean = state.accClean;
    const sampledTrap = state.accTrap;

    push(state.histTimestamps, nowMS, BINS);
    push(state.histClean, sampledClean, BINS);
    push(state.histTrap, sampledTrap, BINS);
    push(state.histTime, state.accTime, 36);
    push(state.histPow, state.accPow, 36);
    push(state.histVenom, state.accVenom, 36);

    const instantRps = sampledClean + sampledTrap;
    state.currentRps = instantRps === 0 && state.currentRps < 0.05 ? 0 : state.currentRps * 0.4 + instantRps * 0.6;
    el.topRps.textContent = state.currentRps.toFixed(1) + " req/s";

    state.accClean = 0;
    state.accTrap = 0;
    state.accTime = 0;
    state.accPow = 0;
    state.accVenom = 0;

    if (state.stage === "deck") {
      renderStreamgraph();
      renderMicroSparks();
    }
  }, 1000);

  /* ---------------- Human-Readable Labels, Severity Badges & Secret Masking ---------------- */
  function classifyThreatReadable(ev) {
    const vec = (ev.vector || "").toLowerCase();
    const obfTag = ev.obfuscated ? " (obfuscated)" : "";

    switch (vec) {
      case "sqli":
        return "SQL injection" + obfTag;
      case "causal_honey_chain":
        return "AI agent causal trap";
      case "ai_agent_cadence":
        return "AI agent burst cadence";
      case "adaptive_immune_antibody":
        return "Adaptive immune antibody";
      case "websocket_upgrade_probe":
        return "WebSocket upgrade probe";
      case "dns_rebinding_or_subdomain_sinkhole":
        return "DNS host sinkhole";
      case "oob_dns_probe":
        return "Out-of-band DNS probe";
      case "browser_tls_spoof":
        return "TLS browser spoofing";
      case "fleet_mesh_preblock":
        return "Fleet Mesh pre-block";
      case "nosqli":
        return "NoSQL operator bypass" + obfTag;
      case "ssti":
        return "Template injection" + obfTag;
      case "cmd_injection":
        return "Command injection" + obfTag;
      case "ssrf":
        return "Cloud metadata SSRF";
      case "xxe":
        return "XML external entity probe";
      case "path_traversal":
        return "Directory traversal" + obfTag;
      case "honey_trap":
        return "Honey-trap route touched";
      case "high_velocity_burst":
        return "High-velocity bot burst";
      case "pow_verified":
      case "pow_verified_inline":
        return "Proof-of-Work cleared";
      case "ransomware_or_tamper":
        return "Honeyfile tamper alert";
      case "scanner_ua":
        return "Automated scanner signature";
      case "sensitive_recon":
        return "Sensitive file recon";
      case "xss_rce":
        return "Script injection probe" + obfTag;
      case "interactive_probe":
        return "Internal endpoint probe";
      default:
        return ev.type === "canary_tripwire" ? "Honeyfile tamper alert" : "Hostile probe intercepted";
    }
  }

  function summarizeDeceptionResponse(ev) {
    if (ev.hashes_fed > 0) {
      return ev.hashes_fed + " Argon2id hashes, fake key fed";
    }
    if (ev.vector === "causal_honey_chain") {
      return "Multi-stage causal shard mirage";
    }
    if (ev.vector === "adaptive_immune_antibody") {
      return "Self-learned antibody diversion";
    }
    if (ev.type === "canary_tripwire" || ev.module === "cobrapreta_canary") {
      return "Decoy " + sanitizeCanaryFilename(ev.path) + " tripwire";
    }
    if (ev.module === "funnelweb") {
      return "Fractal directory tarpit";
    }
    if (ev.type === "ratel_pow_issued") {
      return (ev.pow_bits || 18) + "-bit SHA-256 PoW challenge";
    }
    if (ev.type === "ratel_pow_solved") {
      return "PoW solution verified";
    }
    if (ev.vector === "fleet_mesh_preblock") {
      return "Pre-immunized via Fleet Mesh";
    }
    if (ev.module === "pheromone") {
      return "Dual-key host & session isolated";
    }
    if (ev.stego_verified) {
      return "Synthetic mirage, fake key fed";
    }
    return "Synthetic illusion served";
  }

  function formatCompactTimeSink(ev) {
    if (ev.time_wasted_ms > 0) {
      return "+" + (ev.time_wasted_ms / 1000).toFixed(2) + "s";
    }
    if (ev.pow_bits > 0) {
      const hashes = Math.pow(2, ev.pow_bits);
      if (hashes >= 1000) return Math.round(hashes / 1000) + "k hashes";
      return hashes + " hashes";
    }
    return "Isolated";
  }

  function sanitizeCanaryFilename(rawPath) {
    if (!rawPath) return "honeyfile";
    const norm = String(rawPath).replace(/\\/g, "/");
    const parts = norm.split("/");
    return parts[parts.length - 1] || norm;
  }

  function maskBaitToken(tok) {
    if (!tok) return "";
    const s = String(tok).trim();
    if (s.length <= 14) {
      return s.slice(0, 4) + "\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022";
    }
    return s.slice(0, 12) + "\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022" + s.slice(-4);
  }

  function formatTimeShort(iso) {
    if (!iso) return "-";
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return String(iso).slice(0, 8);
    return d.toISOString().slice(11, 19);
  }

  function resolveSeverityMeta(ev) {
    const raw = (ev.severity || "").toLowerCase();
    if (raw === "critical" || ev.module === "cobrapreta" || ev.module === "cobrapreta_canary") {
      return { short: "CRIT", full: "CRITICAL", cls: "sev-badge sev-badge-critical" };
    }
    if (raw === "warn" || ev.module === "ratel" || ev.module === "funnelweb" || ev.module === "octopus") {
      return { short: "WARN", full: "WARNING", cls: "sev-badge sev-badge-warning" };
    }
    if (ev.type === "ratel_pow_solved") {
      return { short: "OK", full: "VERIFIED", cls: "sev-badge sev-badge-healthy" };
    }
    return { short: "INFO", full: "INFO", cls: "sev-badge sev-badge-info" };
  }

  function prettyLayerName(mod) {
    const map = {
      pheromone: "Pheromone + Immune Shield",
      cobrapreta: "CobraPreta Venom",
      cobrapreta_canary: "Honeyfile Watcher",
      funnelweb: "FunnelWeb Labyrinth",
      ratel: "Ratel PoW Gate",
      octopus: "Mimic Octopus Bandit"
    };
    return map[mod] || mod || "Engine";
  }

  /* ---------------- Hydrate Genuine Rolling History From Real Recent Events ---------------- */
  function hydrateHistoryFromRecentEvents(recentEvents) {
    if (!Array.isArray(recentEvents) || recentEvents.length === 0) return;
    const nowSec = Math.floor(Date.now() / 1000);
    const startSec = nowSec - (BINS - 1);

    for (let i = 0; i < BINS; i++) {
      state.histTimestamps[i] = (startSec + i) * 1000;
      state.histTrap[i] = 0;
    }

    const timeBins = new Array(36).fill(0);
    const powBins = new Array(36).fill(0);
    const venomBins = new Array(36).fill(0);
    const kpiStartSec = nowSec - 35;

    recentEvents.forEach(function (ev) {
      if (!ev || !ev.timestamp) return;
      const evSec = Math.floor(new Date(ev.timestamp).getTime() / 1000);
      if (Number.isNaN(evSec)) return;

      const idx = evSec - startSec;
      if (idx >= 0 && idx < BINS) {
        state.histTrap[idx] += 1;
      }

      const kIdx = evSec - kpiStartSec;
      if (kIdx >= 0 && kIdx < 36) {
        if (ev.time_wasted_ms > 0) timeBins[kIdx] += ev.time_wasted_ms / 1000;
        if (ev.type === "ratel_pow_issued") powBins[kIdx] += 1;
        if (ev.hashes_fed > 0) venomBins[kIdx] += ev.hashes_fed;
      }
    });

    state.histTime = timeBins;
    state.histPow = powBins;
    state.histVenom = venomBins;
  }

  /* ---------------- Sinkhole, Engine Strip & Snapshot Hydration ---------------- */
  function renderSinkhole(snap) {
    const active = Number(snap.active_trapped_attackers || 0);
    el.gaugeActiveVal.textContent = fmtInt(active);
    const nodeCount = Number(snap.labyrinth_nodes_served || 0);
    el.sinkholeNodesBadge.textContent =
      fmtInt(nodeCount) + (nodeCount === 1 ? " fractal node" : " fractal nodes");

    const circ = 307.88;
    const ratio = active === 0 ? 0 : Math.min(1, 0.14 + Math.min(0.86, active / 16));
    el.sinkholeArc.style.strokeDashoffset = (circ * (1 - ratio)).toFixed(2);

    const peers = Array.isArray(snap.trapped_peers) ? snap.trapped_peers : [];
    state.trappedPeers = peers;
    el.peerList.replaceChildren();

    if (peers.length === 0) {
      const empty = document.createElement("div");
      empty.className = "peer-empty";
      empty.textContent = "No hosts currently held in contention";
      el.peerList.appendChild(empty);
      return;
    }

    peers.slice(0, 4).forEach(function (peer) {
      const row = document.createElement("button");
      row.type = "button";
      row.className = "peer-item";
      const left = document.createElement("div");
      const fp = document.createElement("div");
      fp.className = "peer-fp";
      fp.textContent = peer.client_ip || (peer.fingerprint || "session").slice(0, 11);
      const vec = document.createElement("div");
      vec.className = "peer-vec";
      const hitCount = Number(peer.hits || 1);
      vec.textContent =
        classifyThreatReadable({ vector: peer.vector }) +
        ", " +
        fmtInt(hitCount) +
        (hitCount === 1 ? " hit" : " hits");
      left.append(fp, vec);

      const stall = document.createElement("span");
      stall.className = "peer-stall";
      stall.textContent = "+" + ((peer.time_wasted_ms || 0) / 1000).toFixed(2) + "s";

      row.append(left, stall);
      row.addEventListener("click", function () {
        el.searchInput.value = peer.client_ip || peer.fingerprint || "";
        state.searchQuery = el.searchInput.value.toLowerCase();
        renderTable(false);
      });
      el.peerList.appendChild(row);
    });
  }

  function renderBrainAndImmuneBar(snap) {
    const geminiCalls = Number(snap.gemini_calls || 0);
    const ollamaCalls = Number(snap.ollama_calls || 0);

    if (snap.gemini_configured || geminiCalls > 0) {
      el.tierPillGemini.setAttribute("data-state", "active");
      el.tierTextGemini.textContent = "Gemini 2.5 Flash (Active)";
    } else {
      el.tierPillGemini.setAttribute("data-state", "ready");
      el.tierTextGemini.textContent = "Gemini 2.5 Flash (Ready via .env)";
    }

    if (ollamaCalls > 0) {
      el.tierPillOllama.setAttribute("data-state", "active");
      el.tierTextOllama.textContent = "Ollama Local (Active)";
    } else if (snap.ollama_configured) {
      el.tierPillOllama.setAttribute("data-state", "ready");
      el.tierTextOllama.textContent = "Ollama Local (Ready)";
    } else {
      el.tierPillOllama.setAttribute("data-state", "standby");
      el.tierTextOllama.textContent = "Ollama Local (Standby)";
    }

    el.tierPillImmune.setAttribute("data-state", "active");
    el.tierTextImmune.textContent = "Procedural + Adaptive Immune (Active)";

    el.mAntibodies.textContent = fmtInt(snap.antibodies_active || 0);
    el.mQuarantined.textContent = fmtInt(snap.mutations_quarantined || 0);
    el.mPoisonBlocked.textContent = fmtInt(snap.poison_attempts_blocked || 0);
    el.mTopPersona.textContent = snap.top_persona || "python_werkzeug_debug";
  }

  function formatUptime(sec) {
    const s = Math.max(0, Math.floor(Number(sec || 0)));
    const hrs = Math.floor(s / 3600);
    const mins = Math.floor((s % 3600) / 60);
    const rem = s % 60;
    if (hrs > 0) return "Uptime " + hrs + "h " + mins + "m";
    if (mins > 0) return "Uptime " + mins + "m " + rem + "s";
    return "Uptime " + rem + "s";
  }

  function applySnapshot(snap) {
    if (!snap) return;

    const totalReq = Number(snap.total_requests || 0);
    const cleanReq = Number(snap.clean_upstream_passes || 0);
    const intercepted = Math.max(0, totalReq - cleanReq);

    if (state.prevSnap) {
      const dClean = Math.max(0, cleanReq - Number(state.prevSnap.clean_upstream_passes || 0));
      const dTotal = Math.max(0, totalReq - Number(state.prevSnap.total_requests || 0));
      const dTrap = Math.max(0, dTotal - dClean);
      const dTime = Math.max(0, Number(snap.attacker_time_wasted_ms || 0) - Number(state.prevSnap.attacker_time_wasted_ms || 0));
      const dPow = Math.max(0, Number(snap.pow_challenges_issued || 0) - Number(state.prevSnap.pow_challenges_issued || 0));
      const dVen = Math.max(0, Number(snap.decoy_argon2_hashes_fed || 0) - Number(state.prevSnap.decoy_argon2_hashes_fed || 0));

      state.accClean += dClean;
      state.accTrap += dTrap;
      state.accTime += dTime / 1000;
      state.accPow += dPow;
      state.accVenom += dVen;
    } else {
      hydrateHistoryFromRecentEvents(snap.recent_events);
      renderStreamgraph();
      renderMicroSparks();

      if (state.liveSyncPosture) {
        if (Number(snap.canary_alerts || 0) > 0 || Number(snap.active_trapped_attackers || 0) > 0) {
          setPosture("crimson", 0.3);
        } else if (Number(snap.pow_challenges_issued || 0) > 0) {
          setPosture("gold", 0.25);
        }
      }
    }
    state.prevSnap = snap;

    if (el.workspaceModeTag && snap.proxy_mode) {
      el.workspaceModeTag.textContent = "mode: " + snap.proxy_mode;
    }

    el.mCleanPasses.textContent = fmtInt(cleanReq);
    el.mInterceptedCount.textContent = fmtInt(intercepted);

    animateOdometer(el.mActiveTrapped, Number(snap.active_trapped_attackers || 0), fmtInt);
    el.mTotalTrapped.textContent = fmtInt(snap.total_trapped_sessions || 0);

    const wastedMS = Number(snap.attacker_time_wasted_ms || 0);
    animateOdometer(el.mTimeSeconds, wastedMS / 1000, fmtSecNum);
    el.mTimeHours.textContent = (wastedMS / 3600000).toFixed(4) + " hrs";

    animateOdometer(el.mPowHashes, Number(snap.pow_estimated_hashes_forced || 0), fmtInt);
    el.mPowIssued.textContent = fmtInt(snap.pow_challenges_issued || 0);
    el.mPowSolved.textContent = fmtInt(snap.pow_challenges_solved || 0);

    animateOdometer(el.mArgonFed, Number(snap.decoy_argon2_hashes_fed || 0), fmtInt);
    el.mCanaryAlerts.textContent = fmtInt(snap.canary_alerts || 0);

    if (snap.fleet_status === "Mesh Synced") {
      el.fleetStatusText.textContent =
        "Mesh Synced (" + Number(snap.fleet_peers || 0) + " peers)";
    } else {
      el.fleetStatusText.textContent = "Local console";
    }

    el.headerBrain.textContent = snap.ai_brain_mode || "Procedural + Adaptive Immune";
    el.uptime.textContent = formatUptime(snap.uptime_seconds);
    el.footerBrainStats.textContent =
      "Gemini " + fmtInt(snap.gemini_calls || 0) +
      ", Ollama " + fmtInt(snap.ollama_calls || 0) +
      ", Procedural " + fmtInt(snap.procedural_calls || 0) +
      ", Cache " + fmtInt(snap.cache_hits || 0);

    renderBrainAndImmuneBar(snap);
    renderSinkhole(snap);
  }

  /* ---------------- Safe DOM Syntax-Highlighted JSON Viewer (Zero innerHTML) ---------------- */
  function makeTokenSpan(cls, text) {
    const s = document.createElement("span");
    s.className = cls;
    s.textContent = text;
    return s;
  }

  function renderSafeJSONViewer(container, obj) {
    container.replaceChildren();
    container.classList.toggle("is-wrapped", state.jsonWrap);

    let lineNo = 0;
    const nestedPaths = [];

    function pushLine(indentLevel, buildFn) {
      lineNo++;
      const row = document.createElement("div");
      row.className = "json-line";

      const gutter = document.createElement("span");
      gutter.className = "json-ln";
      gutter.textContent = String(lineNo);

      const code = document.createElement("span");
      code.className = "json-code";
      if (indentLevel > 0) {
        code.appendChild(document.createTextNode("  ".repeat(indentLevel)));
      }
      buildFn(code);

      row.append(gutter, code);
      container.appendChild(row);
    }

    function appendPrimitive(target, val) {
      if (typeof val === "string") {
        target.appendChild(makeTokenSpan("json-str", JSON.stringify(val)));
      } else if (typeof val === "number") {
        target.appendChild(makeTokenSpan("json-num", String(val)));
      } else if (typeof val === "boolean" || val === null) {
        target.appendChild(makeTokenSpan("json-bool", String(val)));
      } else {
        target.appendChild(makeTokenSpan("json-punct", String(val)));
      }
    }

    function walkValue(val, keyName, indentLevel, pathKey, isLast) {
      const comma = isLast ? "" : ",";
      const isArr = Array.isArray(val);
      const isObj = val !== null && typeof val === "object" && !isArr;

      if (!isArr && !isObj) {
        pushLine(indentLevel, function (code) {
          if (keyName !== null) {
            code.appendChild(makeTokenSpan("json-key", JSON.stringify(keyName)));
            code.appendChild(makeTokenSpan("json-punct", ": "));
          }
          appendPrimitive(code, val);
          if (comma) code.appendChild(makeTokenSpan("json-punct", comma));
        });
        return;
      }

      const entries = isArr ? val : Object.keys(val);
      const openCh = isArr ? "[" : "{";
      const closeCh = isArr ? "]" : "}";

      if (entries.length === 0) {
        pushLine(indentLevel, function (code) {
          if (keyName !== null) {
            code.appendChild(makeTokenSpan("json-key", JSON.stringify(keyName)));
            code.appendChild(makeTokenSpan("json-punct", ": "));
          }
          code.appendChild(makeTokenSpan("json-punct", openCh + closeCh + comma));
        });
        return;
      }

      if (indentLevel > 0) {
        nestedPaths.push(pathKey);
      }
      const isCollapsed = state.jsonCollapsedPaths.has(pathKey);

      pushLine(indentLevel, function (code) {
        const toggle = document.createElement("button");
        toggle.type = "button";
        toggle.className = "json-fold-btn";
        toggle.setAttribute("aria-expanded", String(!isCollapsed));
        toggle.setAttribute("aria-label", (isCollapsed ? "Expand " : "Collapse ") + (keyName || "object"));
        toggle.textContent = isCollapsed ? "+" : "-";
        toggle.addEventListener("click", function () {
          if (state.jsonCollapsedPaths.has(pathKey)) {
            state.jsonCollapsedPaths.delete(pathKey);
          } else {
            state.jsonCollapsedPaths.add(pathKey);
          }
          renderSafeJSONViewer(container, obj);
        });
        code.appendChild(toggle);

        if (keyName !== null) {
          code.appendChild(makeTokenSpan("json-key", JSON.stringify(keyName)));
          code.appendChild(makeTokenSpan("json-punct", ": "));
        }
        code.appendChild(makeTokenSpan("json-punct", openCh));

        if (isCollapsed) {
          const preview = document.createElement("span");
          preview.className = "json-collapsed-preview";
          preview.textContent = isArr
            ? entries.length + (entries.length === 1 ? " item" : " items")
            : entries.length + (entries.length === 1 ? " key" : " keys");
          code.appendChild(preview);
          code.appendChild(makeTokenSpan("json-punct", closeCh + comma));
        }
      });

      if (isCollapsed) return;

      if (isArr) {
        for (let i = 0; i < val.length; i++) {
          walkValue(val[i], null, indentLevel + 1, pathKey + "[" + i + "]", i === val.length - 1);
        }
      } else {
        for (let i = 0; i < entries.length; i++) {
          const k = entries[i];
          walkValue(val[k], k, indentLevel + 1, pathKey + "." + k, i === entries.length - 1);
        }
      }

      pushLine(indentLevel, function (code) {
        code.appendChild(makeTokenSpan("json-punct", closeCh + comma));
      });
    }

    walkValue(obj, null, 0, "root", true);

    if (el.fJsonMeta) {
      el.fJsonMeta.textContent = lineNo + (lineNo === 1 ? " line" : " lines");
    }
    if (el.jsonCollapseBtn) {
      const hasNested = nestedPaths.length > 0;
      el.jsonCollapseBtn.disabled = !hasNested;
      el.jsonCollapseBtn.style.opacity = hasNested ? "1" : "0.45";
      const allCollapsed = hasNested && nestedPaths.every(function (p) { return state.jsonCollapsedPaths.has(p); });
      state.jsonAllCollapsed = allCollapsed;
      el.jsonCollapseBtn.textContent = allCollapsed ? "Expand nested" : "Collapse nested";
      el.jsonCollapseBtn.dataset.nestedPaths = nestedPaths.join("|");
    }
  }

  /* ---------------- Event Ledger & Forensic Drawer ---------------- */
  function matchesFilters(ev) {
    if (state.selectedModule !== "all" && ev.module !== state.selectedModule) {
      return false;
    }
    if (state.searchQuery) {
      const hay = [
        classifyThreatReadable(ev),
        summarizeDeceptionResponse(ev),
        ev.fingerprint,
        ev.client_ip,
        ev.vector,
        ev.module
      ].join(" ").toLowerCase();
      if (!hay.includes(state.searchQuery)) return false;
    }
    return true;
  }

  function buildDisplayFrame(ev) {
    const displayFrame = Object.assign({}, ev);
    if (displayFrame.module === "cobrapreta_canary" && displayFrame.path) {
      displayFrame.path = sanitizeCanaryFilename(displayFrame.path);
    }
    if (displayFrame.stego_sample && !state.baitRevealed) {
      displayFrame.stego_sample = maskBaitToken(displayFrame.stego_sample);
    }
    return displayFrame;
  }

  function syncDrawerBaitView() {
    const ev = state.activeDrawerEvent;
    if (!ev) return;

    const stegoBox = document.getElementById("f-stego-box");
    if (ev.stego_verified && ev.stego_sample) {
      el.fStegoBadge.className = "meta-chip is-verified";
      el.fStegoBadge.textContent = "HMAC decoy verified";
      if (stegoBox) stegoBox.classList.add("has-decoy");
      el.revealBaitBtn.hidden = false;
      el.revealBaitBtn.textContent = state.baitRevealed ? "Hide bait" : "Reveal bait";
      const shown = state.baitRevealed ? ev.stego_sample : maskBaitToken(ev.stego_sample);
      el.fStegoToken.textContent = shown + " (" + (ev.stego_kind || "synthetic_decoy") + ")";
    } else {
      el.fStegoBadge.className = "meta-chip";
      el.fStegoBadge.textContent = "Zero wire markers";
      if (stegoBox) stegoBox.classList.remove("has-decoy");
      el.revealBaitBtn.hidden = true;
      el.fStegoToken.textContent = "No synthetic bait key emitted on this event";
    }

    renderSafeJSONViewer(el.fJson, buildDisplayFrame(ev));
  }

  el.revealBaitBtn.addEventListener("click", function () {
    state.baitRevealed = !state.baitRevealed;
    syncDrawerBaitView();
  });

  if (el.jsonWrapBtn) {
    el.jsonWrapBtn.addEventListener("click", function () {
      state.jsonWrap = !state.jsonWrap;
      el.jsonWrapBtn.classList.toggle("is-active", state.jsonWrap);
      el.jsonWrapBtn.setAttribute("aria-pressed", String(state.jsonWrap));
      el.fJson.classList.toggle("is-wrapped", state.jsonWrap);
    });
  }

  if (el.jsonCollapseBtn) {
    el.jsonCollapseBtn.addEventListener("click", function () {
      if (!state.activeDrawerEvent) return;
      const raw = el.jsonCollapseBtn.dataset.nestedPaths || "";
      const paths = raw ? raw.split("|") : [];
      if (state.jsonAllCollapsed) {
        paths.forEach(function (p) { state.jsonCollapsedPaths.delete(p); });
      } else {
        paths.forEach(function (p) { state.jsonCollapsedPaths.add(p); });
      }
      renderSafeJSONViewer(el.fJson, buildDisplayFrame(state.activeDrawerEvent));
    });
  }

  function syncSelectedRowHighlight() {
    const rows = el.tbody.querySelectorAll("tr[data-event-id]");
    rows.forEach(function (r) {
      const match = state.selectedEventID !== null && Number(r.dataset.eventId) === Number(state.selectedEventID);
      r.classList.toggle("is-selected", match);
      r.setAttribute("aria-selected", String(match));
    });
  }

  function openForensicDrawer(ev, triggerRow) {
    state.activeDrawerEvent = ev;
    state.selectedEventID = ev.id;
    state.lastTriggerRow = triggerRow || null;
    state.baitRevealed = false;
    state.jsonCollapsedPaths.clear();

    const isCanary = ev.module === "cobrapreta_canary" || ev.type === "canary_tripwire";
    const cleanPath = isCanary ? sanitizeCanaryFilename(ev.path) : (ev.path || "/");
    const sevMeta = resolveSeverityMeta(ev);

    el.fEventId.textContent = "Event #" + ev.id;
    el.fSeverityBadge.className = sevMeta.cls;
    el.fSeverityText.textContent = sevMeta.full;
    el.drawerTitle.textContent = classifyThreatReadable(ev);

    el.fIp.textContent = ev.client_ip || "Local filesystem";
    el.fFp.textContent = ev.fingerprint || "honeyfile_watcher";
    el.fTime.textContent = formatTimeShort(ev.timestamp) + " UTC";
    el.fTarget.textContent = (ev.method ? ev.method + " " : "") + cleanPath;

    el.fRaw.textContent = isCanary ? cleanPath : (ev.raw_payload || cleanPath);
    el.fCanonical.textContent = isCanary ? cleanPath : (ev.canonical_payload || cleanPath.toLowerCase());

    const rawBlock = document.getElementById("f-raw-block");
    if (ev.obfuscated) {
      el.fObfBadge.className = "meta-chip is-alert";
      el.fObfBadge.textContent = "Evasion stripped";
      if (el.fRawTag) el.fRawTag.textContent = "Obfuscated wire input";
      if (rawBlock) rawBlock.classList.add("has-evasion");
    } else {
      el.fObfBadge.className = "meta-chip";
      el.fObfBadge.textContent = "Direct wire";
      if (el.fRawTag) el.fRawTag.textContent = "Observed input";
      if (rawBlock) rawBlock.classList.remove("has-evasion");
    }

    el.fTransforms.replaceChildren();
    if (Array.isArray(ev.transforms)) {
      ev.transforms.forEach(function (tr) {
        const chip = document.createElement("span");
        chip.className = "meta-chip";
        chip.textContent = tr;
        el.fTransforms.appendChild(chip);
      });
    }

    el.fModule.textContent = prettyLayerName(ev.module);
    el.fVector.textContent = (ev.vector || "intercepted") + (ev.score ? " (score " + ev.score + ")" : "");
    el.fPersona.textContent = ev.persona || "edge_gateway";
    el.fTier.textContent = ev.brain_tier || "Procedural + Adaptive Immune";
    el.fDetail.textContent = ev.detail || "";

    el.fCostMs.textContent = ev.time_wasted_ms > 0 ? "+" + (ev.time_wasted_ms / 1000).toFixed(2) + "s delay" : "Stateless gate";
    if (ev.hashes_fed > 0) {
      el.fCostCrypto.textContent = ev.hashes_fed + " Argon2id (19 MiB x 2) rows";
    } else if (ev.pow_bits > 0) {
      el.fCostCrypto.textContent = "2^" + ev.pow_bits + " SHA-256 client hashes";
    } else if (isCanary) {
      el.fCostCrypto.textContent = "SHA-256 honeyfile tripwire";
    } else {
      el.fCostCrypto.textContent = "Dual-key host & session trap";
    }

    syncDrawerBaitView();
    syncSelectedRowHighlight();

    el.drawerBackdrop.hidden = false;
    el.drawer.hidden = false;
    const dc = el.drawer.querySelector(".drawer-content");
    if (dc) dc.scrollTop = 0;
    el.drawerClose.focus({ preventScroll: true });
  }

  function closeForensicDrawer() {
    if (el.drawer.hidden) return;
    el.drawer.hidden = true;
    el.drawerBackdrop.hidden = true;
    state.activeDrawerEvent = null;
    state.selectedEventID = null;
    syncSelectedRowHighlight();
    if (state.lastTriggerRow && document.body.contains(state.lastTriggerRow)) {
      state.lastTriggerRow.focus({ preventScroll: true });
    }
    state.lastTriggerRow = null;
  }

  function renderTable(animateNew) {
    const filtered = state.events.filter(matchesFilters);
    el.tbody.replaceChildren();

    if (filtered.length === 0) {
      const tr = document.createElement("tr");
      tr.className = "empty-row";
      const td = document.createElement("td");
      td.colSpan = 6;
      const box = document.createElement("div");
      box.className = "empty-box";
      const p1 = document.createElement("p");
      p1.className = "empty-title";
      p1.textContent = state.events.length === 0
        ? "Standing guard in silence"
        : "No intercepted events match this filter";
      const p2 = document.createElement("p");
      p2.className = "empty-desc";
      p2.textContent = "Run scripts/arena_barrage.sh against 127.0.0.1:8080 to inspect live interceptions.";
      box.append(p1, p2);
      td.appendChild(box);
      tr.appendChild(td);
      el.tbody.appendChild(tr);
      return;
    }

    for (let i = filtered.length - 1; i >= 0; i--) {
      const ev = filtered[i];
      const tr = document.createElement("tr");
      tr.tabIndex = 0;
      tr.dataset.eventId = String(ev.id);

      const isSelected = state.selectedEventID !== null && Number(state.selectedEventID) === Number(ev.id);
      if (isSelected) {
        tr.classList.add("is-selected");
      }
      tr.setAttribute("aria-selected", String(isSelected));

      if (animateNew && i === filtered.length - 1 && ev.id === state.lastEventID) {
        tr.classList.add("is-entering");
      }

      const tdTime = document.createElement("td");
      tdTime.className = "cell-time tabular";
      tdTime.textContent = formatTimeShort(ev.timestamp);
      tr.appendChild(tdTime);

      const sevMeta = resolveSeverityMeta(ev);
      const tdSev = document.createElement("td");
      const badge = document.createElement("span");
      badge.className = sevMeta.cls;
      const dot = document.createElement("i");
      dot.className = "sev-dot";
      dot.setAttribute("aria-hidden", "true");
      const sevText = document.createElement("span");
      sevText.textContent = sevMeta.short;
      badge.append(dot, sevText);
      tdSev.appendChild(badge);
      tr.appendChild(tdSev);

      const tdThreat = document.createElement("td");
      const lbl = document.createElement("span");
      lbl.className = "threat-label";
      lbl.textContent = classifyThreatReadable(ev);
      tdThreat.appendChild(lbl);
      tr.appendChild(tdThreat);

      const tdIP = document.createElement("td");
      tdIP.className = "cell-ip tabular";
      tdIP.textContent = ev.client_ip || "Local filesystem";
      tr.appendChild(tdIP);

      const tdResp = document.createElement("td");
      tdResp.className = "cell-response";
      tdResp.textContent = summarizeDeceptionResponse(ev);
      tr.appendChild(tdResp);

      const tdSink = document.createElement("td");
      tdSink.className = "align-right cell-sink tabular";
      tdSink.textContent = formatCompactTimeSink(ev);
      tr.appendChild(tdSink);

      tr.addEventListener("click", function () { openForensicDrawer(ev, tr); });
      tr.addEventListener("keydown", function (e) {
        if (e.key === "Enter" || e.key === " ") {
          e.preventDefault();
          openForensicDrawer(ev, tr);
        } else if (e.key === "ArrowDown") {
          e.preventDefault();
          const next = tr.nextElementSibling;
          if (next && next.tabIndex === 0) next.focus();
        } else if (e.key === "ArrowUp") {
          e.preventDefault();
          const prev = tr.previousElementSibling;
          if (prev && prev.tabIndex === 0) prev.focus();
        }
      });

      el.tbody.appendChild(tr);
    }
  }

  function flashCell(id) {
    const node = document.getElementById(id);
    if (!node || prefersReducedMotion) return;
    node.classList.add("is-flashing");
    setTimeout(function () { node.classList.remove("is-flashing"); }, 420);
  }

  function handleIncomingEvent(ev) {
    state.lastEventID = ev.id;
    if (ev.type === "cobrapreta_venom" || ev.type === "canary_tripwire" || ev.vector === "causal_honey_chain") {
      triggerLivePostureWave("crimson", 1.0);
      flashCell("kpi-venom");
    } else if (ev.type === "funnelweb_tarpit") {
      triggerLivePostureWave("crimson", 0.65);
      flashCell("kpi-time");
    } else if (ev.type === "ratel_pow_issued") {
      triggerLivePostureWave(state.activePostureKey === "crimson" ? "crimson" : "gold", 0.65);
      flashCell("kpi-pow");
    } else if (ev.type === "pheromone_tag") {
      triggerLivePostureWave("gold", 0.75);
      flashCell("kpi-trapped");
    }
  }

  function connectSSE() {
    const params = new URLSearchParams(window.location.search);
    const tok = params.get("token");
    const url = tok ? "/api/events?token=" + encodeURIComponent(tok) : "/api/events";
    const es = new EventSource(url);

    es.onopen = function () {
      el.connLabel.textContent = "Live stream";
      el.connDot.className = "live-dot";
    };

    es.onmessage = function (msg) {
      try {
        const payload = JSON.parse(msg.data);
        if (payload.snapshot && !state.paused) {
          applySnapshot(payload.snapshot);
        }
        if (payload.kind === "init" && payload.snapshot && Array.isArray(payload.snapshot.recent_events)) {
          state.events = payload.snapshot.recent_events.slice(-state.maxEvents);
          renderTable(false);
        } else if (payload.kind === "event" && payload.event) {
          state.events.push(payload.event);
          if (state.events.length > state.maxEvents) state.events.shift();
          if (!state.paused) {
            handleIncomingEvent(payload.event);
            renderTable(true);
          }
        }
      } catch (_) {}
    };

    es.onerror = function () {
      el.connLabel.textContent = "Reconnecting";
      el.connDot.className = "live-dot is-offline";
    };
  }

  /* ---------------- Controls Wiring ---------------- */
  el.segBtns.forEach(function (btn) {
    btn.addEventListener("click", function () {
      el.segBtns.forEach(function (b) {
        b.classList.remove("is-active");
        b.setAttribute("aria-selected", "false");
      });
      btn.classList.add("is-active");
      btn.setAttribute("aria-selected", "true");
      state.selectedModule = btn.getAttribute("data-module") || "all";
      syncTabUnderline();
      renderTable(false);
    });
  });

  el.searchInput.addEventListener("input", function () {
    state.searchQuery = el.searchInput.value.trim().toLowerCase();
    renderTable(false);
  });

  el.pauseBtn.addEventListener("click", function () {
    state.paused = !state.paused;
    el.pauseBtn.setAttribute("aria-pressed", String(state.paused));
    el.pauseBtn.textContent = state.paused ? "Resume" : "Pause";
    if (!state.paused) renderTable(false);
  });

  el.clearBtn.addEventListener("click", function () {
    state.events = [];
    closeForensicDrawer();
    renderTable(false);
  });

  el.drawerClose.addEventListener("click", closeForensicDrawer);
  el.drawerBackdrop.addEventListener("click", closeForensicDrawer);
  document.addEventListener("keydown", function (e) {
    if (e.key === "Escape" && !el.drawer.hidden) closeForensicDrawer();
  });

  connectSSE();
})();
