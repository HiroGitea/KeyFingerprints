/// Zero-dependency browser collector SDK served at `GET /sdk/kf-collector.js`.
///
/// Design invariants:
/// - Never computes a visitor_id on the client; collects raw hashed traits and posts them
///   with a server-issued one-time nonce to `POST /v1/identify`.
/// - Privacy-safe micro-behavior summary ONLY computes timing/geometry ratios (CV, entropy);
///   it NEVER captures `event.key`, `event.code`, text content, or raw screen coordinates.
pub const COLLECTOR_JS: &str = r##"(function (global) {
  "use strict";

  async function sha256Hex(input) {
    var data = new TextEncoder().encode(String(input));
    if (global.crypto && global.crypto.subtle) {
      var hash = await global.crypto.subtle.digest("SHA-256", data);
      return Array.from(new Uint8Array(hash))
        .map(function (b) { return b.toString(16).padStart(2, "0"); })
        .join("");
    }
    var h = 2166136261;
    for (var i = 0; i < data.length; i++) {
      h ^= data[i];
      h = Math.imul(h, 16777619);
    }
    return (h >>> 0).toString(16).padStart(8, "0");
  }

  async function collectCanvas() {
    try {
      var c = document.createElement("canvas");
      c.width = 240;
      c.height = 60;
      var ctx = c.getContext("2d");
      if (!ctx) return null;
      ctx.textBaseline = "top";
      ctx.font = "14px 'Arial', sans-serif";
      ctx.fillStyle = "#f60";
      ctx.fillRect(10, 10, 100, 30);
      ctx.fillStyle = "#069";
      ctx.fillText("KeyFingerprints:1.0", 14, 18);
      ctx.strokeStyle = "rgba(102, 204, 0, 0.7)";
      ctx.beginPath();
      ctx.arc(160, 30, 18, 0, Math.PI * 2);
      ctx.stroke();
      return await sha256Hex(c.toDataURL());
    } catch (_) {
      return null;
    }
  }

  async function collectWebGL() {
    try {
      var c = document.createElement("canvas");
      var gl = c.getContext("webgl") || c.getContext("experimental-webgl");
      if (!gl) return { webgl: null, vendor: null };
      var dbg = gl.getExtension("WEBGL_debug_renderer_info");
      var vendor = dbg ? gl.getParameter(dbg.UNMASKED_VENDOR_WEBGL) : gl.getParameter(gl.VENDOR);
      var renderer = dbg ? gl.getParameter(dbg.UNMASKED_RENDERER_WEBGL) : gl.getParameter(gl.RENDERER);
      var exts = (gl.getSupportedExtensions() || []).join(",");
      var fp = await sha256Hex(vendor + "|" + renderer + "|" + exts);
      return { webgl: fp, vendor: String(vendor || "") + "|" + String(renderer || "") };
    } catch (_) {
      return { webgl: null, vendor: null };
    }
  }

  async function collectAudio() {
    try {
      var AC = global.OfflineAudioContext || global.webkitOfflineAudioContext;
      if (!AC) return null;
      var ctx = new AC(1, 4410, 44100);
      var osc = ctx.createOscillator();
      osc.type = "triangle";
      osc.frequency.value = 10000;
      var comp = ctx.createDynamicsCompressor();
      osc.connect(comp);
      comp.connect(ctx.destination);
      osc.start(0);
      var buf = await ctx.startRendering();
      var ch = buf.getChannelData(0);
      var acc = 0;
      for (var i = 450; i < Math.min(ch.length, 4000); i++) {
        acc += Math.abs(ch[i]);
      }
      return await sha256Hex(acc.toFixed(8));
    } catch (_) {
      return null;
    }
  }

  async function collectFonts() {
    try {
      var probe = ["Arial", "Verdana", "Times New Roman", "Courier New", "Georgia", "Trebuchet MS", "Impact", "PingFang SC", "Microsoft YaHei", "SF Pro Display", "Segoe UI", "Ubuntu", "Noto Sans"];
      var span = document.createElement("span");
      span.style.cssText = "position:absolute;left:-9999px;font-size:48px;line-height:normal;";
      span.textContent = "mmmmmmmmmmlli";
      document.body.appendChild(span);
      span.style.fontFamily = "monospace";
      var baseW = span.offsetWidth;
      var found = [];
      for (var i = 0; i < probe.length; i++) {
        span.style.fontFamily = "'" + probe[i] + "', monospace";
        if (span.offsetWidth !== baseW) found.push(probe[i]);
      }
      document.body.removeChild(span);
      return await sha256Hex(found.join(","));
    } catch (_) {
      return null;
    }
  }

  async function collectComponents() {
    var canvas = await collectCanvas();
    var gl = await collectWebGL();
    var audio = await collectAudio();
    var fonts_hash = await collectFonts();
    return {
      canvas: canvas,
      webgl: gl.webgl,
      webgl_vendor: gl.vendor,
      audio: audio,
      fonts_hash: fonts_hash,
      screen: global.screen ? (global.screen.width + "x" + global.screen.height + "x" + (global.devicePixelRatio || 1)) : null,
      color_depth: global.screen ? Number(global.screen.colorDepth || 0) : null,
      timezone: (global.Intl && Intl.DateTimeFormat) ? Intl.DateTimeFormat().resolvedOptions().timeZone : null,
      platform: (navigator.userAgentData && navigator.userAgentData.platform) || navigator.platform || null,
      hardware_concurrency: navigator.hardwareConcurrency ? Math.max(1, Math.round(Number(navigator.hardwareConcurrency))) : null,
      device_memory: navigator.deviceMemory ? Math.max(1, Math.round(Number(navigator.deviceMemory))) : null,
      languages: (navigator.languages || [navigator.language]).filter(Boolean).join(","),
      touch_points: typeof navigator.maxTouchPoints === "number" ? navigator.maxTouchPoints : null
    };
  }

  function collectSignals() {
    var headless = !!(
      navigator.webdriver ||
      /HeadlessChrome/i.test(navigator.userAgent || "") ||
      (navigator.plugins && navigator.plugins.length === 0 && !/Mobile/i.test(navigator.userAgent || ""))
    );
    return {
      user_agent: navigator.userAgent || null,
      webdriver: !!navigator.webdriver,
      integrity_noise: false,
      headless_hint: headless
    };
  }

  async function identify(opts) {
    var baseUrl = (opts && opts.baseUrl ? opts.baseUrl : "").replace(/\/+$/, "");
    var chResp = await fetch(baseUrl + "/v1/challenge", { credentials: "include" });
    if (!chResp.ok) throw new Error("kf challenge failed: " + chResp.status);
    var ch = await chResp.json();

    var components = await collectComponents();
    var signals = collectSignals();
    var ts = Math.floor(Date.now() / 1000);

    var idResp = await fetch(baseUrl + "/v1/identify", {
      method: "POST",
      credentials: "include",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        nonce: ch.nonce,
        ts: ts,
        components: components,
        signals: signals
      })
    });
    if (!idResp.ok) throw new Error("kf identify failed: " + idResp.status);
    return await idResp.json();
  }

  function cv(arr) {
    if (arr.length < 4) return null;
    var sum = 0;
    for (var i = 0; i < arr.length; i++) sum += arr[i];
    var mean = sum / arr.length;
    if (mean <= 1e-6) return 0;
    var v = 0;
    for (var j = 0; j < arr.length; j++) {
      var d = arr[j] - mean;
      v += d * d;
    }
    return Math.sqrt(v / arr.length) / mean;
  }

  // Privacy-safe client micro-behavior sampler: NEVER reads event.key, event.code, or text.
  function createMicroBehaviorSampler() {
    var dwells = [];
    var flights = [];
    var angles = [];
    var jitterCount = 0;
    var moveCount = 0;
    var lastKeyDownTs = null;
    var lastKeyUpTs = null;
    var prevPt = null;
    var prevVec = null;

    function onKeyDown() {
      var now = performance.now();
      if (lastKeyUpTs !== null && now - lastKeyUpTs < 2000 && flights.length < 128) {
        flights.push(now - lastKeyUpTs);
      }
      lastKeyDownTs = now;
    }
    function onKeyUp() {
      var now = performance.now();
      if (lastKeyDownTs !== null && now - lastKeyDownTs < 1000 && dwells.length < 128) {
        dwells.push(now - lastKeyDownTs);
      }
      lastKeyUpTs = now;
    }
    function onPointerMove(e) {
      var pt = { x: e.clientX, y: e.clientY, t: performance.now() };
      if (prevPt) {
        var dx = pt.x - prevPt.x;
        var dy = pt.y - prevPt.y;
        var dist = Math.hypot(dx, dy);
        if (dist > 2) {
          moveCount++;
          var vec = { dx: dx / dist, dy: dy / dist };
          if (prevVec) {
            var dot = Math.max(-1, Math.min(1, vec.dx * prevVec.dx + vec.dy * prevVec.dy));
            var ang = Math.acos(dot);
            if (angles.length < 256) angles.push(ang);
            if (ang > 0.03) jitterCount++;
          }
          prevVec = vec;
        }
      }
      prevPt = pt;
    }

    document.addEventListener("keydown", onKeyDown, { passive: true });
    document.addEventListener("keyup", onKeyUp, { passive: true });
    document.addEventListener("pointermove", onPointerMove, { passive: true });

    return {
      snapshotAndReset: function () {
        var sampleCount = dwells.length + flights.length + moveCount;
        var curEntropy = null;
        if (angles.length >= 6) {
          var bins = [0, 0, 0, 0, 0, 0];
          for (var i = 0; i < angles.length; i++) {
            var b = Math.min(5, Math.floor((angles[i] / Math.PI) * 6));
            bins[b]++;
          }
          var h = 0;
          for (var k = 0; k < bins.length; k++) {
            if (bins[k] > 0) {
              var p = bins[k] / angles.length;
              h -= p * Math.log2(p);
            }
          }
          curEntropy = h / Math.log2(6);
        }
        var summary = {
          key_dwell_cv: cv(dwells),
          key_flight_cv: cv(flights),
          pointer_curvature_entropy: curEntropy,
          pointer_jitter_ratio: moveCount >= 6 ? (jitterCount / moveCount) : null,
          sample_count: sampleCount
        };
        dwells = [];
        flights = [];
        angles = [];
        jitterCount = 0;
        moveCount = 0;
        return summary;
      },
      stop: function () {
        document.removeEventListener("keydown", onKeyDown);
        document.removeEventListener("keyup", onKeyUp);
        document.removeEventListener("pointermove", onPointerMove);
      }
    };
  }

  // Automatic periodic behavior reporter connecting micro-behavior sampling to POST /v1/behavior/heartbeat.
  function startBehaviorMonitor(opts) {
    var baseUrl = (opts && opts.baseUrl ? opts.baseUrl : "").replace(/\/+$/, "");
    var endpoint = (opts && opts.endpoint) || (baseUrl + "/v1/behavior/heartbeat");
    var intervalMs = Math.max(5000, Number((opts && opts.intervalMs) || 30000));
    var sessionId = (opts && opts.sessionId) || null;
    var routeGroupFn = (opts && typeof opts.routeGroup === "function")
      ? opts.routeGroup
      : function () { return (opts && opts.routeGroup) || global.location.pathname || "/"; };

    var sampler = createMicroBehaviorSampler();
    var stopped = false;

    async function flush(useKeepalive) {
      if (stopped) return;
      var summary = sampler.snapshotAndReset();
      var payload = {
        session_id: sessionId,
        route_group: String(routeGroupFn()),
        sensitive: !!(opts && opts.sensitive),
        micro_behavior: summary
      };
      try {
        var headers = { "Content-Type": "application/json" };
        if (sessionId) headers["X-KF-Session-Id"] = sessionId;
        var resp = await fetch(endpoint, {
          method: "POST",
          credentials: "include",
          keepalive: !!useKeepalive,
          headers: headers,
          body: JSON.stringify(payload)
        });
        if (opts && typeof opts.onDecision === "function" && resp.ok) {
          opts.onDecision(await resp.json());
        }
      } catch (_) {}
    }

    var timer = global.setInterval(function () { flush(false); }, intervalMs);
    function onVisChange() {
      if (document.visibilityState === "hidden") flush(true);
    }
    document.addEventListener("visibilitychange", onVisChange);

    return {
      flush: function () { return flush(false); },
      stop: function () {
        stopped = true;
        global.clearInterval(timer);
        document.removeEventListener("visibilitychange", onVisChange);
        sampler.stop();
      }
    };
  }

  global.KeyFingerprints = {
    identify: identify,
    collectComponents: collectComponents,
    createMicroBehaviorSampler: createMicroBehaviorSampler,
    startBehaviorMonitor: startBehaviorMonitor
  };
})(window);
"##;
