// K Language Flagship Website & Documentation — KUI Design & Interactive Studio
(function () {
  var SVG_NS = "http://www.w3.org/2000/svg";

  function getActiveLang() {
    return document.documentElement.getAttribute("data-lang") || "en";
  }

  function isZh() {
    return getActiveLang() === "zh";
  }

  function clamp01(v) {
    return v < 0 ? 0 : v > 1 ? 1 : v;
  }

  function easeOutCubic(t) {
    var u = 1 - clamp01(t);
    return 1 - u * u * u;
  }

  function easeOutQuart(t) {
    var u = 1 - clamp01(t);
    return 1 - u * u * u * u;
  }

  function easeInCubic(t) {
    var c = clamp01(t);
    return c * c * c;
  }

  function easeInOut(t) {
    var c = clamp01(t);
    return c * c * (3 - 2 * c);
  }

  function easeMove(t) {
    var c = clamp01(t);
    if (c < 0.38) {
      var u = c / 0.38;
      return 0.42 * u * u;
    }
    var v = 1 - (c - 0.38) / 0.62;
    return 1 - 0.58 * v * v * v;
  }

  function lerpU8(a, b, t) {
    return Math.max(0, Math.min(255, Math.round(a + (b - a) * t)));
  }

  // ---------- Sliding Capsule Pill Indicators ----------
  function syncPillBar(bar, animate) {
    if (!bar) return;
    var active = bar.querySelector('[aria-current="true"], [aria-pressed="true"]');
    if (!active) return;
    var br = bar.getBoundingClientRect();
    var ar = active.getBoundingClientRect();
    if (br.width <= 0 || ar.width <= 0) return;
    if (animate) bar.setAttribute("data-indicator-animate", "");
    bar.style.setProperty("--pill-x", (ar.left - br.left + bar.scrollLeft).toFixed(1) + "px");
    bar.style.setProperty("--pill-y", (ar.top - br.top).toFixed(1) + "px");
    bar.style.setProperty("--pill-w", ar.width.toFixed(1) + "px");
    bar.style.setProperty("--pill-h", ar.height.toFixed(1) + "px");
    bar.setAttribute("data-indicator-ready", "");
  }

  function syncAllPillBars(animate) {
    document.querySelectorAll("[data-k-pill-bar]").forEach(function (bar) {
      syncPillBar(bar, animate);
    });
  }

  // ---------- Locale, Theme & Accent ----------
  function applyLocale(lang) {
    document.documentElement.setAttribute("data-lang", lang);

    document.querySelectorAll("[data-en][data-zh]").forEach(function (el) {
      if (el.hasAttribute("data-copied")) return;
      el.textContent = lang === "zh" ? el.getAttribute("data-zh") : el.getAttribute("data-en");
    });

    document.querySelectorAll("[data-en-href][data-zh-href]").forEach(function (el) {
      el.setAttribute("href", lang === "zh" ? el.getAttribute("data-zh-href") : el.getAttribute("data-en-href"));
    });

    document.querySelectorAll("[data-en-title][data-zh-title]").forEach(function (el) {
      var ttl = lang === "zh" ? el.getAttribute("data-zh-title") : el.getAttribute("data-en-title");
      el.setAttribute("title", ttl);
      el.setAttribute("aria-label", ttl);
    });

    document.querySelectorAll("[data-en-placeholder][data-zh-placeholder]").forEach(function (el) {
      el.setAttribute("placeholder", lang === "zh" ? el.getAttribute("data-zh-placeholder") : el.getAttribute("data-en-placeholder"));
    });

    document.querySelectorAll(".lang-option").forEach(function (opt) {
      opt.setAttribute("aria-checked", opt.getAttribute("data-lang-val") === lang ? "true" : "false");
    });

    if (window.__kRefreshLocaleViews) window.__kRefreshLocaleViews();
    requestAnimationFrame(function () { syncAllPillBars(false); });
  }

  function themedDiagramUrl(url) {
    if (!url || url.indexOf("diagrams/svg/") === -1) return url;
    var clean = url.replace(/\/diagrams\/svg\/(zh\/)?dark\//, "/diagrams/svg/$1");
    var dark = document.documentElement.getAttribute("data-theme") === "dark";
    if (!dark) return clean;
    return clean.replace(/\/diagrams\/svg\/(zh\/)?([^/?#]+\.svg)/, "/diagrams/svg/$1dark/$2");
  }

  function syncThemeDiagrams() {
    var atlasImg = document.getElementById("k-atlas-img");
    var atlasSvg = document.getElementById("k-atlas-svg-link");
    if (atlasImg && atlasImg.getAttribute("src")) {
      var nextAtlas = themedDiagramUrl(atlasImg.getAttribute("src"));
      atlasImg.setAttribute("src", nextAtlas);
      if (atlasSvg) atlasSvg.setAttribute("href", nextAtlas);
    }
    var lbImg = document.getElementById("k-lightbox-img");
    var lbOpen = document.getElementById("k-lightbox-open");
    if (lbImg && lbImg.getAttribute("src")) {
      var nextLb = themedDiagramUrl(lbImg.getAttribute("src"));
      lbImg.setAttribute("src", nextLb);
      if (lbOpen && lbOpen.getAttribute("href") && lbOpen.getAttribute("href") !== "#") {
        lbOpen.setAttribute("href", themedDiagramUrl(lbOpen.getAttribute("href")));
      }
    }
    document.querySelectorAll('.doc-body img[src*="diagrams/svg/"]').forEach(function (img) {
      var cur = img.getAttribute("src");
      if (cur) img.setAttribute("src", themedDiagramUrl(cur));
      var parentA = img.closest('a[href*="diagrams/svg/"]');
      if (parentA) {
        parentA.setAttribute("href", themedDiagramUrl(parentA.getAttribute("href")));
      }
    });
  }

  function isReducedMotion() {
    return !!(window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches);
  }

  // ---------- KUI Reversible Frozen-Viewport Theme Wipe (theme.rs + surface.rs 1:1) ----------
  function initTheme() {
    var rootEl = document.documentElement;
    var wipeState = null;
    var pressState = null;
    var epochCounter = 0;
    syncThemeDiagrams();

    function isDarkNow() {
      return rootEl.getAttribute("data-theme") === "dark";
    }
    function themeIntent() {
      return wipeState ? wipeState.intent : isDarkNow();
    }
    function themeName(dark) {
      return dark ? "dark" : "light";
    }
    function applyThemeAttr(dark) {
      rootEl.setAttribute("data-theme", themeName(dark));
      syncThemeDiagrams();
    }
    function showIconIntent(dark) {
      rootEl.setAttribute("data-kui-theme-intent", themeName(dark));
    }
    function releaseWipe() {
      if (wipeState) {
        if (wipeState.layer && wipeState.layer.parentNode) wipeState.layer.remove();
        wipeState.animations.forEach(function (a) { try { a.cancel(); } catch (e) {} });
        wipeState = null;
      }
      rootEl.removeAttribute("data-kui-theme-intent");
      rootEl.removeAttribute("data-kui-theme-transition");
    }

    function openingMaskPath(el) {
      var r = el.getBoundingClientRect();
      var st = window.getComputedStyle(el);
      var radii = [
        "border-top-left-radius",
        "border-top-right-radius",
        "border-bottom-right-radius",
        "border-bottom-left-radius"
      ].map(function (k) {
        var v = parseFloat(st.getPropertyValue(k)) || 0;
        return Math.max(0, Math.min(v, Math.min(r.width, r.height) / 2));
      });
      var tl = radii[0], tr = radii[1], br = radii[2], bl = radii[3];
      var l = r.left, t = r.top, rt = r.left + r.width, b = r.top + r.height;
      return '<path fill="black" d="M' + (l + tl) + " " + t + "H" + (rt - tr) +
        "Q" + rt + " " + t + " " + rt + " " + (t + tr) +
        "V" + (b - br) + "Q" + rt + " " + b + " " + (rt - br) + " " + b +
        "H" + (l + bl) + "Q" + l + " " + b + " " + l + " " + (b - bl) +
        "V" + (t + tl) + "Q" + l + " " + t + " " + (l + tl) + " " + t + 'Z"/>';
    }

    function cloneSurfaceNode(src, scrolls) {
      if (src.nodeType === 3) return src.cloneNode(false);
      if (src.nodeType !== 1) return null;
      var tag = src.tagName;
      if (tag === "SCRIPT" || tag === "STYLE" || tag === "LINK" || tag === "TEMPLATE" || tag === "IFRAME" || src.hasAttribute("data-kui-surface")) {
        return null;
      }
      var copy = src.cloneNode(false);
      copy.removeAttribute("id");
      copy.removeAttribute("autofocus");
      if (tag === "INPUT") {
        copy.value = src.value;
        copy.checked = src.checked;
      } else if (tag === "CANVAS") {
        try {
          var ctx = copy.getContext("2d");
          if (ctx) ctx.drawImage(src, 0, 0);
        } catch (e) {}
      }
      if (src.scrollTop !== 0 || src.scrollLeft !== 0) {
        scrolls.push([copy, src.scrollLeft, src.scrollTop]);
      }
      if (!src.hasAttribute("hidden")) {
        var closedDetails = tag === "DETAILS" && !src.hasAttribute("open");
        for (var ch = src.firstChild; ch; ch = ch.nextSibling) {
          if (closedDetails && ch.nodeName !== "SUMMARY") continue;
          var clonedChild = cloneSurfaceNode(ch, scrolls);
          if (clonedChild) copy.appendChild(clonedChild);
        }
      }
      return copy;
    }

    function freezeOutgoingSurface(fromTheme, triggerEl) {
      if (!document.body || typeof document.body.animate !== "function") return null;
      var layer = document.createElement("div");
      layer.setAttribute("data-kui-surface", fromTheme);
      layer.setAttribute("data-kui-frozen", fromTheme);
      layer.setAttribute("inert", "");
      layer.setAttribute("aria-hidden", "true");
      var vp = document.createElement("div");
      vp.className = "kui-frozen-viewport";
      var scrolls = [];
      var children = document.body.children;
      for (var i = 0; i < children.length; i++) {
        var node = cloneSurfaceNode(children[i], scrolls);
        if (node) vp.appendChild(node);
      }
      if (triggerEl) {
        var h = window.innerHeight || 1;
        var w = rootEl.clientWidth || window.innerWidth || 1;
        var svg = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ' + w + " " + h + '">' +
          '<mask id="cuts"><rect width="100%" height="100%" fill="white"/>' + openingMaskPath(triggerEl) + '</mask>' +
          '<rect width="100%" height="100%" fill="white" mask="url(#cuts)"/></svg>';
        vp.style.maskImage = 'url("data:image/svg+xml,' + encodeURIComponent(svg) + '")';
        vp.style.webkitMaskImage = vp.style.maskImage;
      }
      layer.appendChild(vp);
      document.body.appendChild(layer);
      vp.scrollTo(window.scrollX || 0, window.scrollY || 0);
      scrolls.forEach(function (item) {
        item[0].scrollLeft = item[1];
        item[0].scrollTop = item[2];
      });
      var opts = { duration: 380, easing: "cubic-bezier(.22,1,.36,1)", fill: "both" };
      var a1 = layer.animate({ transform: ["translateX(0%)", "translateX(100%)"] }, opts);
      var a2 = vp.animate({ transform: ["translateX(0%)", "translateX(-100%)"] }, opts);
      return { layer: layer, animations: [a1, a2] };
    }

    function watchWipe(anim, ep, reversing, dark) {
      if (!anim || !anim.finished) { releaseWipe(); return; }
      anim.finished.then(function () {
        if (ep !== epochCounter) return;
        if (reversing) applyThemeAttr(dark);
        if (ep === epochCounter) releaseWipe();
      }).catch(function () {});
    }

    function moveToTheme(dark, triggerEl) {
      if (dark === themeIntent()) return;
      var ep = ++epochCounter;
      if (wipeState) {
        wipeState.intent = dark;
        var reversing = dark !== wipeState.to;
        wipeState.animations.forEach(function (a) {
          a.playbackRate = reversing ? -1 : 1;
          a.play();
        });
        showIconIntent(dark);
        if (!reversing && isDarkNow() !== dark) applyThemeAttr(dark);
        watchWipe(wipeState.animations[0], ep, reversing, dark);
        return;
      }
      if (isReducedMotion() || document.hidden || document.getElementById("kt-gpui-frame")) {
        applyThemeAttr(dark);
        return;
      }
      var frozen = freezeOutgoingSurface(themeName(!dark), triggerEl);
      if (!frozen) {
        applyThemeAttr(dark);
        return;
      }
      wipeState = { layer: frozen.layer, animations: frozen.animations, to: dark, intent: dark };
      rootEl.setAttribute("data-kui-theme-transition", "playing");
      applyThemeAttr(dark);
      showIconIntent(dark);
      watchWipe(frozen.animations[0], ep, false, dark);
    }

    function chooseTheme(dark, triggerEl) {
      try {
        localStorage.setItem("theme", themeName(dark));
        localStorage.setItem("k-docs-theme", themeName(dark));
      } catch (e) {}
      moveToTheme(dark, triggerEl);
    }

    document.addEventListener("pointerdown", function (e) {
      if (!e.isPrimary || e.button !== 0) return;
      var btn = e.target.closest && e.target.closest("[data-theme-toggle]");
      if (!btn) return;
      try { btn.setPointerCapture(e.pointerId); } catch (err) {}
      var prior = themeIntent();
      chooseTheme(!prior, btn);
      pressState = { owner: btn, prior: prior, pointerId: e.pointerId };
    });

    ["pointerup", "lostpointercapture", "pointercancel"].forEach(function (evName) {
      document.addEventListener(evName, function (e) {
        if (!pressState || e.pointerId !== pressState.pointerId) return;
        var st = pressState;
        pressState = null;
        if (evName === "pointerup") {
          var r = st.owner.getBoundingClientRect();
          var inside = e.clientX >= r.left && e.clientX <= r.right && e.clientY >= r.top && e.clientY <= r.bottom;
          if (!inside) chooseTheme(st.prior, st.owner);
        } else if (evName === "pointercancel") {
          chooseTheme(st.prior, st.owner);
        }
      });
    });

    document.addEventListener("click", function (e) {
      var btn = e.target.closest && e.target.closest("[data-theme-toggle]");
      if (!btn) return;
      if (e.detail === 0) {
        chooseTheme(!themeIntent(), btn);
      }
    });
  }

  // ---------- KUI Accent Presets + Custom 2D HSV Editor + Language Menu (accent.rs + shell.rs 1:1) ----------
  var KUI_PRESETS = [
    ["neutral", 0x000000, 0xffffff],
    ["blue", 0x245bc4, 0x8bb4ff],
    ["violet", 0x7142b6, 0xbc9cff],
    ["teal", 0x08776d, 0x68d4c4],
    ["rose", 0xb93c67, 0xff94b3],
    ["amber", 0x955a08, 0xf4be69]
  ];

  function parseHexRgb(val) {
    if (!val) return null;
    var d = val.trim().replace(/^#/, "");
    if (!/^[0-9a-fA-F]+$/.test(d)) return null;
    var n = parseInt(d, 16);
    if (d.length === 3) return ((n & 0xf00) * 0x1100) | ((n & 0xf0) * 0x110) | ((n & 0xf) * 0x11);
    if (d.length === 6) return n;
    return null;
  }
  function rgbToHex(rgb) {
    return "#" + ("000000" + (rgb >>> 0).toString(16)).slice(-6);
  }
  function contrastInk(rgb) {
    var chans = [(rgb >> 16) & 255, (rgb >> 8) & 255, rgb & 255].map(function (v) {
      var c = v / 255;
      return c <= 0.04045 ? c / 12.92 : Math.pow((c + 0.055) / 1.055, 2.4);
    });
    return (chans[0] * 0.2126 + chans[1] * 0.7152 + chans[2] * 0.0722) > 0.179129 ? "#000000" : "#ffffff";
  }
  function rgbToHsv(rgb, fallbackH) {
    var r = ((rgb >> 16) & 255) / 255, g = ((rgb >> 8) & 255) / 255, b = (rgb & 255) / 255;
    var v = Math.max(r, g, b), d = v - Math.min(r, g, b);
    var h = fallbackH || 0;
    if (d !== 0) {
      var sec = v === r ? (g - b) / d : (v === g ? 2 + (b - r) / d : 4 + (r - g) / d);
      h = ((sec * 60) % 360 + 360) % 360;
    }
    return { h: h, s: v === 0 ? 0 : d / v, v: v };
  }
  function hsvToRgb(hsv) {
    var c = hsv.s * hsv.v;
    var sec = ((hsv.h % 360) + 360) % 360 / 60;
    var x = c * (1 - Math.abs((sec % 2) - 1));
    var idx = Math.floor(sec) % 6;
    var arr = idx === 0 ? [c, x, 0] : idx === 1 ? [x, c, 0] : idx === 2 ? [0, c, x] :
              idx === 3 ? [0, x, c] : idx === 4 ? [x, 0, c] : [c, 0, x];
    var m = hsv.v - c;
    return (Math.round((arr[0] + m) * 255) << 16) | (Math.round((arr[1] + m) * 255) << 8) | Math.round((arr[2] + m) * 255);
  }

  function closeShellMenus(restoreFocus, closeAccentEditorCb) {
    [["[data-accent-trigger]", "[data-accent-menu]"], ["[data-lang-trigger]", "[data-lang-menu]"]].forEach(function (pair) {
      var trig = document.querySelector(pair[0]);
      var menu = document.querySelector(pair[1]);
      if (!trig || trig.getAttribute("aria-expanded") !== "true") return;
      trig.setAttribute("aria-expanded", "false");
      if (restoreFocus) trig.focus();
      if (pair[1] === "[data-accent-menu]") {
        if (menu) menu.setAttribute("inert", "");
        if (closeAccentEditorCb) closeAccentEditorCb();
      } else if (menu) {
        menu.setAttribute("hidden", "");
      }
    });
  }

  function initAccent() {
    var rootEl = document.documentElement;
    var picker = document.querySelector("[data-accent-picker]");
    var trig = document.querySelector("[data-accent-trigger]");
    var menu = document.querySelector("[data-accent-menu]");
    if (!picker || !trig || !menu) return;

    var saved = "neutral";
    var customRgb = 0x245bc4;
    try {
      saved = localStorage.getItem("kui-accent") || localStorage.getItem("k-docs-accent") || rootEl.getAttribute("data-accent") || "neutral";
      var sc = localStorage.getItem("kui-custom-accent");
      var parsedCustom = parseHexRgb(sc) !== null ? parseHexRgb(sc) : parseHexRgb(saved);
      if (parsedCustom !== null) customRgb = parsedCustom;
    } catch (e) {}

    var state = { committed: saved, custom: customRgb, draft: null, animId: 0 };

    function endpointFor(val) {
      for (var i = 0; i < KUI_PRESETS.length; i++) {
        if (KUI_PRESETS[i][0] === val) return [KUI_PRESETS[i][1], KUI_PRESETS[i][2], val === "neutral" ? 0 : 16];
      }
      var rgb = parseHexRgb(val);
      return rgb !== null ? [rgb, rgb, 16] : null;
    }

    function applyAccentValue(val, animate) {
      var ep = endpointFor(val);
      if (!ep) return;
      var prevEp = endpointFor(rootEl.getAttribute("data-accent") || "neutral") || ep;
      rootEl.setAttribute("data-accent", val);
      var custom = parseHexRgb(val);
      if (custom !== null) {
        rootEl.style.setProperty("--custom-accent", rgbToHex(custom));
        rootEl.style.setProperty("--custom-ink", contrastInk(custom));
      } else {
        rootEl.style.removeProperty("--custom-accent");
        rootEl.style.removeProperty("--custom-ink");
      }
      var token = ++state.animId;
      if (!animate || isReducedMotion() || document.hidden || (prevEp[0] === ep[0] && prevEp[1] === ep[1])) {
        ["--accent-light", "--accent-dark", "--ink-light", "--ink-dark", "--accent-wash"].forEach(function (k) {
          rootEl.style.removeProperty(k);
        });
        return;
      }
      var start = performance.now();
      function frame(now) {
        if (token !== state.animId) return;
        var t = Math.min(1, (now - start) / 180);
        var e = 1 - Math.pow(1 - t, 3);
        if (t >= 1) {
          ["--accent-light", "--accent-dark", "--ink-light", "--ink-dark", "--accent-wash"].forEach(function (k) {
            rootEl.style.removeProperty(k);
          });
          return;
        }
        var lRgb = (lerpU8((prevEp[0] >> 16) & 255, (ep[0] >> 16) & 255, e) << 16) |
                   (lerpU8((prevEp[0] >> 8) & 255, (ep[0] >> 8) & 255, e) << 8) |
                   lerpU8(prevEp[0] & 255, ep[0] & 255, e);
        var dRgb = (lerpU8((prevEp[1] >> 16) & 255, (ep[1] >> 16) & 255, e) << 16) |
                   (lerpU8((prevEp[1] >> 8) & 255, (ep[1] >> 8) & 255, e) << 8) |
                   lerpU8(prevEp[1] & 255, ep[1] & 255, e);
        rootEl.style.setProperty("--accent-light", rgbToHex(lRgb));
        rootEl.style.setProperty("--accent-dark", rgbToHex(dRgb));
        rootEl.style.setProperty("--ink-light", contrastInk(lRgb));
        rootEl.style.setProperty("--ink-dark", contrastInk(dRgb));
        rootEl.style.setProperty("--accent-wash", (prevEp[2] + (ep[2] - prevEp[2]) * e).toFixed(1) + "%");
        requestAnimationFrame(frame);
      }
      requestAnimationFrame(frame);
    }

    function markSelected() {
      var which = state.committed.charAt(0) === "#" ? "custom" : state.committed;
      var sw = document.querySelector("[data-custom-swatch]");
      if (sw) sw.style.setProperty("--saved-custom", rgbToHex(state.custom));
      document.querySelectorAll("[data-accent-value]").forEach(function (el) {
        var sel = el.getAttribute("data-accent-value") === which;
        el.setAttribute("aria-checked", sel ? "true" : "false");
      });
    }

    function commitAccent(val) {
      if (!endpointFor(val)) return;
      state.committed = val;
      var parsed = parseHexRgb(val);
      if (parsed !== null) {
        state.custom = parsed;
        try { localStorage.setItem("kui-custom-accent", val); } catch (e) {}
      }
      try {
        localStorage.setItem("kui-accent", val);
        localStorage.setItem("k-docs-accent", val);
      } catch (e) {}
      applyAccentValue(val, true);
      markSelected();
    }

    function setHexValid(ok) {
      var inp = document.querySelector("[data-hex-input]");
      var err = document.querySelector("[data-hex-error]");
      var app = document.querySelector("[data-custom-apply]");
      if (inp) inp.setAttribute("aria-invalid", ok ? "false" : "true");
      if (err) { if (ok) err.setAttribute("hidden", ""); else err.removeAttribute("hidden"); }
      if (app) { if (ok) app.removeAttribute("disabled"); else app.setAttribute("disabled", ""); }
    }

    function renderEditor(hsv, keepInput) {
      var panel = document.querySelector("[data-custom-accent-editor]");
      if (!panel) return;
      state.draft = hsv;
      var hexVal = rgbToHex(hsvToRgb(hsv));
      panel.style.setProperty("--hue", String(hsv.h));
      panel.style.setProperty("--saturation", (100 * hsv.s) + "%");
      panel.style.setProperty("--top", (100 * (1 - hsv.v)) + "%");
      panel.style.setProperty("--draft", hexVal);
      var hexInp = document.querySelector("[data-hex-input]");
      if (!keepInput && hexInp) hexInp.value = hexVal.toUpperCase();
      [["hue", hsv.h, "°"], ["saturation", 100 * hsv.s, "%"], ["brightness", 100 * hsv.v, "%"]].forEach(function (row) {
        var n = String(Math.round(row[1]));
        var rInp = document.querySelector("[data-" + row[0] + "]");
        var rTxt = document.querySelector("[data-" + row[0] + "-text]");
        if (rInp) rInp.value = n;
        if (rTxt) rTxt.textContent = n + row[2];
      });
      setHexValid(true);
      applyAccentValue(hexVal, false);
    }

    function openEditor() {
      picker.setAttribute("data-editing", "");
      menu.setAttribute("inert", "");
      var ed = document.querySelector("[data-custom-accent-editor]");
      if (ed) ed.removeAttribute("hidden");
      renderEditor(rgbToHsv(state.custom, 0), false);
    }

    function closeEditor() {
      var hadDraft = !!state.draft;
      state.draft = null;
      if (hadDraft) applyAccentValue(state.committed, true);
      picker.removeAttribute("data-editing");
      var ed = document.querySelector("[data-custom-accent-editor]");
      if (ed) ed.setAttribute("hidden", "");
    }
    window.__kCloseAccentEditor = closeEditor;

    applyAccentValue(state.committed, false);
    markSelected();

    trig.addEventListener("click", function (e) {
      e.stopPropagation();
      if (trig.getAttribute("aria-expanded") === "true") {
        closeShellMenus(true, closeEditor);
      } else {
        closeShellMenus(false, closeEditor);
        trig.setAttribute("aria-expanded", "true");
        menu.removeAttribute("inert");
        var cur = menu.querySelector('[data-accent-value][aria-checked="true"]') || menu.querySelector("[data-accent-value]");
        if (cur) cur.focus();
      }
    });

    picker.addEventListener("click", function (e) {
      var opt = e.target.closest("[data-accent-value]");
      if (opt) {
        var v = opt.getAttribute("data-accent-value");
        if (v === "custom") openEditor();
        else { commitAccent(v); closeShellMenus(true, closeEditor); }
        return;
      }
      if (e.target.closest("[data-custom-back]")) {
        closeEditor();
        menu.removeAttribute("inert");
        var co = menu.querySelector('[data-accent-value="custom"]');
        if (co) co.focus();
      } else if (e.target.closest("[data-custom-cancel]")) {
        closeShellMenus(true, closeEditor);
      } else if (e.target.closest("[data-custom-apply]")) {
        var hi = document.querySelector("[data-hex-input]");
        var rgb = hi ? parseHexRgb(hi.value) : null;
        if (rgb !== null) {
          state.draft = null;
          commitAccent(rgbToHex(rgb));
          closeShellMenus(true, closeEditor);
        }
      }
    });

    picker.addEventListener("input", function (e) {
      if (!state.draft) return;
      var t = e.target;
      var hsv = { h: state.draft.h, s: state.draft.s, v: state.draft.v };
      if (t.hasAttribute("data-hex-input")) {
        var rgb = parseHexRgb(t.value);
        if (rgb !== null) renderEditor(rgbToHsv(rgb, hsv.h), true);
        else setHexValid(false);
      } else if (t.hasAttribute("data-hue")) {
        hsv.h = parseFloat(t.value) || 0;
        renderEditor(hsv, false);
      } else if (t.hasAttribute("data-saturation")) {
        hsv.s = (parseFloat(t.value) || 0) / 100;
        renderEditor(hsv, false);
      } else if (t.hasAttribute("data-brightness")) {
        hsv.v = (parseFloat(t.value) || 0) / 100;
        renderEditor(hsv, false);
      }
    });

    var draggingSv = false;
    var svPlane = picker.querySelector("[data-sv-surface]");
    if (svPlane) {
      var updateSvFromPointer = function (e) {
        if (!state.draft) return;
        var rect = svPlane.getBoundingClientRect();
        if (rect.width <= 0 || rect.height <= 0) return;
        var s = clamp01((e.clientX - rect.left) / rect.width);
        var v = clamp01(1 - (e.clientY - rect.top) / rect.height);
        renderEditor({ h: state.draft.h, s: s, v: v }, false);
      };
      svPlane.addEventListener("pointerdown", function (e) {
        draggingSv = true;
        try { svPlane.setPointerCapture(e.pointerId); } catch (err) {}
        updateSvFromPointer(e);
      });
      svPlane.addEventListener("pointermove", function (e) {
        if (draggingSv) updateSvFromPointer(e);
      });
      ["pointerup", "lostpointercapture", "pointercancel"].forEach(function (ev) {
        svPlane.addEventListener(ev, function () { draggingSv = false; });
      });
    }
  }

  function initLanguageDropdown() {
    var btn = document.querySelector("[data-lang-trigger]");
    var pop = document.querySelector("[data-lang-menu]");
    if (!btn || !pop) return;

    applyLocale(getActiveLang());

    btn.addEventListener("click", function (e) {
      e.stopPropagation();
      if (btn.getAttribute("aria-expanded") === "true") {
        closeShellMenus(true, window.__kCloseAccentEditor);
      } else {
        closeShellMenus(false, window.__kCloseAccentEditor);
        btn.setAttribute("aria-expanded", "true");
        pop.removeAttribute("hidden");
        var activeOpt = pop.querySelector('.lang-option[aria-checked="true"]') || pop.querySelector(".lang-option");
        if (activeOpt) activeOpt.focus();
      }
    });

    pop.addEventListener("click", function (e) {
      var opt = e.target.closest(".lang-option");
      if (!opt) return;
      var targetLang = opt.getAttribute("data-lang-val");
      var targetHref = opt.getAttribute("data-target-href");
      var isPaired = opt.getAttribute("data-paired") === "true";
      var pageLang = document.documentElement.getAttribute("data-page-lang") || "en";

      try { localStorage.setItem("k-docs-lang", targetLang); } catch (err) {}
      closeShellMenus(false, window.__kCloseAccentEditor);

      if (isPaired && targetLang !== pageLang && targetHref) {
        e.preventDefault();
        window.location.href = targetHref;
        return;
      }
      e.preventDefault();
      applyLocale(targetLang);
    });

    document.addEventListener("pointerdown", function (e) {
      if (!e.target.closest || !e.target.closest("[data-accent-picker],[data-lang]")) {
        closeShellMenus(false, window.__kCloseAccentEditor);
      }
    }, true);

    document.addEventListener("keydown", function (e) {
      if (e.key === "Escape") {
        if ((btn.getAttribute("aria-expanded") === "true") ||
            (document.querySelector("[data-accent-trigger]") && document.querySelector("[data-accent-trigger]").getAttribute("aria-expanded") === "true")) {
          e.preventDefault();
          closeShellMenus(true, window.__kCloseAccentEditor);
        }
      }
    });
  }

  // ---------- Kense Topbar Mega-Popovers, Island Bounce & Logo Springs (company/nav.rs 1:1) ----------
  function initKenseMegaNav() {
    var cluster = document.querySelector("[data-kense-nav-cluster]");
    var veil = document.querySelector("[data-kense-nav-veil]");
    if (!cluster) return;

    var openKey = null;
    var closeTimer = null;
    var islandTimer = null;
    var springs = [];
    var rafId = 0;
    var lastMs = 0;

    function clearCloseTimer() {
      if (closeTimer !== null) { clearTimeout(closeTimer); closeTimer = null; }
    }

    function pulseIsland() {
      if (isReducedMotion()) return;
      if (islandTimer !== null) clearTimeout(islandTimer);
      cluster.setAttribute("data-island-press", "");
      islandTimer = setTimeout(function () {
        cluster.removeAttribute("data-island-press");
        islandTimer = null;
      }, 150);
    }

    function clearColHighlights(scope) {
      scope.querySelectorAll("[data-mega-col]").forEach(function (col) {
        col.removeAttribute("data-has-highlight");
        var hl = col.querySelector(".kense-mega-highlight");
        if (hl) hl.style.opacity = "0";
      });
    }

    function updateColHighlight(entry) {
      var col = entry.closest("[data-mega-col]");
      if (!col) return;
      var panel = col.closest(".kense-mega-panel");
      if (panel) {
        panel.querySelectorAll("[data-mega-col]").forEach(function (other) {
          if (other !== col) {
            other.removeAttribute("data-has-highlight");
            var ohl = other.querySelector(".kense-mega-highlight");
            if (ohl) ohl.style.opacity = "0";
          }
        });
      }
      var hl = col.querySelector(".kense-mega-highlight");
      if (!hl) return;
      var wasActive = col.hasAttribute("data-has-highlight");
      var cr = col.getBoundingClientRect();
      var er = entry.getBoundingClientRect();
      var x = er.left - cr.left;
      var y = er.top - cr.top;
      if (!wasActive) hl.style.transition = "opacity 0.14s ease";
      col.setAttribute("data-has-highlight", "");
      hl.style.width = er.width.toFixed(1) + "px";
      hl.style.height = er.height.toFixed(1) + "px";
      hl.style.transform = "translate3d(" + x.toFixed(1) + "px," + y.toFixed(1) + "px,0)";
      if (!wasActive) {
        void hl.offsetWidth;
        hl.style.removeProperty("transition");
      }
      hl.style.opacity = "1";
    }

    function tickSprings(now) {
      rafId = 0;
      if (isReducedMotion() || springs.length === 0) {
        springs.forEach(function (s) { s.el.style.removeProperty("transform"); });
        springs.length = 0;
        lastMs = 0;
        return;
      }
      var dt = lastMs === 0 ? 0.016 : Math.max(0.001, Math.min(0.04, (now - lastMs) / 1000));
      lastMs = now;
      var k = 720, c = 34;
      for (var i = springs.length - 1; i >= 0; i--) {
        var s = springs[i];
        var acc = -k * (s.scale - 1) - c * s.vel;
        s.vel += acc * dt;
        s.scale = Math.max(0.76, Math.min(1.18, s.scale + s.vel * dt));
        if (Math.abs(s.scale - 1) < 0.002 && Math.abs(s.vel) < 0.02) {
          s.el.style.removeProperty("transform");
          springs.splice(i, 1);
        } else {
          s.el.style.transform = "scale(" + s.scale.toFixed(4) + ")";
        }
      }
      if (springs.length > 0) rafId = requestAnimationFrame(tickSprings);
      else lastMs = 0;
    }

    function kickLogo(logo) {
      if (isReducedMotion()) return;
      var found = null;
      for (var i = 0; i < springs.length; i++) {
        if (springs[i].el === logo) { found = springs[i]; break; }
      }
      if (found) found.vel = -4.2;
      else springs.push({ el: logo, scale: 0.94, vel: -4.2 });
      if (!rafId) rafId = requestAnimationFrame(tickSprings);
    }

    function setMenu(key) {
      clearCloseTimer();
      var next = key || null;
      if (openKey === next) return;
      if (next) {
        closeShellMenus(false, window.__kCloseAccentEditor);
        pulseIsland();
      }
      openKey = next;
      if (next) cluster.setAttribute("data-menu-active", "");
      else cluster.removeAttribute("data-menu-active");

      cluster.querySelectorAll("[data-kense-menu-toggle]").forEach(function (btn) {
        btn.setAttribute("aria-expanded", btn.getAttribute("data-kense-menu-toggle") === next ? "true" : "false");
      });
      cluster.querySelectorAll("[data-kense-mega]").forEach(function (panel) {
        var active = panel.getAttribute("data-kense-mega") === next;
        if (active) {
          panel.setAttribute("data-open", "");
          panel.removeAttribute("inert");
          panel.setAttribute("aria-hidden", "false");
        } else {
          panel.removeAttribute("data-open");
          panel.setAttribute("inert", "");
          panel.setAttribute("aria-hidden", "true");
          clearColHighlights(panel);
        }
      });
      if (veil) {
        if (next) veil.setAttribute("data-open", "");
        else veil.removeAttribute("data-open");
      }
    }

    cluster.addEventListener("pointerover", function (e) {
      if (e.pointerType === "touch") return;
      clearCloseTimer();
      var btn = e.target.closest && e.target.closest("[data-kense-menu-toggle]");
      if (btn) {
        clearColHighlights(cluster);
        if ((window.innerWidth || 1024) >= 760) setMenu(btn.getAttribute("data-kense-menu-toggle"));
        return;
      }
      if (e.target.closest && e.target.closest(".company-nav-link")) {
        setMenu(null);
        return;
      }
      var entry = e.target.closest && e.target.closest("[data-mega-entry]");
      if (entry) {
        updateColHighlight(entry);
        var logo = entry.querySelector("[data-mega-logo]");
        if (logo) kickLogo(logo);
      } else {
        clearColHighlights(cluster);
      }
    });

    cluster.addEventListener("pointerleave", function (e) {
      if (e.pointerType === "touch") return;
      clearColHighlights(cluster);
      if (!openKey) return;
      clearCloseTimer();
      closeTimer = setTimeout(function () { setMenu(null); }, 175);
    });

    cluster.addEventListener("pointerdown", function (e) {
      if (e.target.closest && e.target.closest(".company-nav-link")) {
        pulseIsland();
      }
    });

    cluster.addEventListener("click", function (e) {
      var btn = e.target.closest && e.target.closest("[data-kense-menu-toggle]");
      if (btn) {
        e.preventDefault();
        var k = btn.getAttribute("data-kense-menu-toggle");
        setMenu(openKey === k ? null : k);
        return;
      }
      if (e.target.closest && e.target.closest(".kense-mega-panel a")) {
        setMenu(null);
      }
    });

    if (veil) veil.addEventListener("click", function () { setMenu(null); });
    document.addEventListener("pointerdown", function (e) {
      if (openKey && !cluster.contains(e.target)) setMenu(null);
    });
    document.addEventListener("keydown", function (e) {
      if (e.key === "Escape" && openKey) {
        var k = openKey;
        e.preventDefault();
        setMenu(null);
        var btn = cluster.querySelector('[data-kense-menu-toggle="' + k + '"]');
        if (btn) btn.focus();
      }
    });
  }

  function initMobileNav() {
    var btn = document.getElementById("k-mobile-nav");
    var backdrop = document.getElementById("k-aside-backdrop");
    if (!btn) return;

    function closeDrawer() {
      document.body.classList.remove("aside-open");
      btn.setAttribute("aria-expanded", "false");
    }

    btn.addEventListener("click", function () {
      var open = document.body.classList.toggle("aside-open");
      btn.setAttribute("aria-expanded", open ? "true" : "false");
    });

    if (backdrop) backdrop.addEventListener("click", closeDrawer);
    document.addEventListener("keydown", function (e) {
      if (e.key === "Escape") closeDrawer();
    });
    document.querySelectorAll("aside.aside .sb-row").forEach(function (a) {
      a.addEventListener("click", closeDrawer);
    });
  }

  function copyText(text, btn, flashGuideMsg) {
    if (!navigator.clipboard) return;
    navigator.clipboard.writeText(text).then(function () {
      if (btn) {
        var span = btn.querySelector("span") || btn;
        var orig = isZh() ? (btn.getAttribute("data-zh") || span.textContent) : (btn.getAttribute("data-en") || span.textContent);
        btn.setAttribute("data-copied", "true");
        span.textContent = isZh() ? "已复制" : "Copied";
        clearTimeout(btn._copyTimer);
        btn._copyTimer = setTimeout(function () {
          btn.removeAttribute("data-copied");
          span.textContent = orig;
        }, 1450);
      }
      if (flashGuideMsg && window.__kShowGuideHint) {
        window.__kShowGuideHint(flashGuideMsg, 1800);
      }
    }).catch(function () {});
  }

  // ---------- Zero-Reflow 60fps KProductIntro ----------
  var K_EXTRUDE_VERTICES = [
    [146, 72], [178, 72], [196, 90], [196, 350], [178, 368], [146, 368], [128, 350], [128, 90],
    [214, 206], [342, 72], [424, 72], [292, 220],
    [284, 206], [432, 368], [344, 368], [214, 236],
    [248, 188], [280, 220], [248, 252], [216, 220],
    [76, 124], [76, 316], [476, 124], [476, 316]
  ];

  var activeIntroCancel = null;

  function playProductIntro(forceReplay) {
    return false;
  }

  function _unusedPlayProductIntro(forceReplay) {
    var hero = document.querySelector("[data-k-intro-hero]");
    var curtain = document.querySelector("[data-k-product-intro]");
    if (!hero || !curtain) return false;

    var reduced = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    if ((reduced || document.hidden) && !forceReplay) return false;

    if (!forceReplay) {
      if (window.scrollY > 12 || (window.location.hash && window.location.hash.length > 1)) {
        return false;
      }
      var key = curtain.getAttribute("data-intro-key") || "kfik:product-intro:v1";
      var shouldPlay = false;
      try {
        var params = new URLSearchParams(window.location.search);
        if (params.get("intro") === "1") shouldPlay = true;
        var armed = sessionStorage.getItem("kfik:product-intro:armed") === "1";
        if (armed) {
          sessionStorage.removeItem("kfik:product-intro:armed");
          shouldPlay = true;
        }
        var ref = document.referrer || "";
        if (ref && ref.indexOf("/kfik/") === -1 && ref.indexOf("README.zh-CN") === -1) {
          shouldPlay = true;
        }
        if (!shouldPlay && sessionStorage.getItem(key) !== "1") {
          shouldPlay = true;
        }
        if (!shouldPlay) return false;
        sessionStorage.setItem(key, "1");
      } catch (e) {}
    } else {
      window.scrollTo(0, 0);
    }

    if (activeIntroCancel) activeIntroCancel();

    var backdrop = curtain.querySelector(".k-intro-backdrop");
    var stage = curtain.querySelector(".k-intro-stage");
    var baseGroup = curtain.querySelector(".k-intro-extrude-base");
    var edgesGroup = curtain.querySelector(".k-intro-extrude-edges");
    var targetTitle = hero.querySelector("[data-k-intro-title]");
    var targetLead = hero.querySelector("[data-k-intro-lead]");
    if (!backdrop || !stage || !baseGroup || !edgesGroup || !targetTitle || !targetLead) return false;

    var EXTRUDE_DX = 26;
    var EXTRUDE_DY = -34;
    var DRAW_END = 720;
    var EXTRUDE_AT = 720;
    var EXTRUDE_DUR = 380;
    var HANDOFF_AT = 1060;
    var MOVE_DUR = 640;
    var REVEAL_DUR = 280;
    var HANDOFF_END = HANDOFF_AT + MOVE_DUR;
    var TOTAL_MS = HANDOFF_END + REVEAL_DUR;

    edgesGroup.innerHTML = "";
    edgesGroup.setAttribute("stroke-dasharray", "1");
    edgesGroup.setAttribute("stroke-dashoffset", "1");
    K_EXTRUDE_VERTICES.forEach(function (pt) {
      var line = document.createElementNS(SVG_NS, "line");
      line.setAttribute("x1", pt[0]);
      line.setAttribute("y1", pt[1]);
      line.setAttribute("x2", pt[0] + EXTRUDE_DX);
      line.setAttribute("y2", pt[1] + EXTRUDE_DY);
      line.setAttribute("pathLength", "1");
      edgesGroup.appendChild(line);
    });

    var guidePaths = Array.prototype.map.call(
      curtain.querySelectorAll(".k-intro-guides [data-k-trace]"),
      function (el) { el.setAttribute("style", "opacity:0;stroke-dashoffset:1"); return { el: el, settled: false }; }
    );
    var outlinePaths = Array.prototype.map.call(
      curtain.querySelectorAll(".k-intro-outline [data-k-trace]"),
      function (el) { el.setAttribute("style", "opacity:0;stroke-dashoffset:1"); return { el: el, settled: false }; }
    );

    hero.removeAttribute("data-k-intro-playing");
    hero.removeAttribute("data-k-intro-settled");
    var vw = window.innerWidth || 1440;
    var vh = window.innerHeight || 900;
    var titleRect = targetTitle.getBoundingClientRect();
    var leadRect = targetLead.getBoundingClientRect();
    var gap = Math.max(18, Math.min(72, leadRect.top - titleRect.bottom));
    var stageAnchor = Math.max(vh * 0.54, Math.min(vh * 0.74, vh - titleRect.height - leadRect.height - 56));
    var titleDeltaY = stageAnchor - titleRect.top;
    var leadDeltaY = stageAnchor + titleRect.height + Math.min(gap, 26) - leadRect.top;

    var floatTitle = targetTitle.cloneNode(true);
    floatTitle.removeAttribute("id");
    floatTitle.removeAttribute("data-k-intro-title");
    floatTitle.setAttribute("aria-hidden", "true");
    floatTitle.className = "k-intro-floater k-intro-floater--title";
    floatTitle.style.cssText =
      "display:flex;flex-wrap:wrap;justify-content:center;align-items:center;gap:0.22em 0.26em;" +
      "font-family:var(--font-display);font-size:" + getComputedStyle(targetTitle).fontSize + ";" +
      "font-weight:580;letter-spacing:-0.055em;line-height:1.14;" +
      "left:" + titleRect.left.toFixed(2) + "px;top:" + titleRect.top.toFixed(2) + "px;" +
      "width:" + titleRect.width.toFixed(2) + "px;height:" + titleRect.height.toFixed(2) + "px;opacity:0;";
    var floatPrefix = floatTitle.querySelector(".k-title-prefix");

    var floatLead = targetLead.cloneNode(true);
    floatLead.removeAttribute("id");
    floatLead.removeAttribute("data-k-intro-lead");
    floatLead.setAttribute("aria-hidden", "true");
    floatLead.className = "k-lead k-intro-floater k-intro-floater--lead";
    floatLead.style.cssText =
      "left:" + leadRect.left.toFixed(2) + "px;top:" + leadRect.top.toFixed(2) + "px;" +
      "width:" + leadRect.width.toFixed(2) + "px;height:" + leadRect.height.toFixed(2) + "px;opacity:0;";

    var topbar = document.querySelector("header.topbar");
    var topbarH = topbar ? Math.max(48, topbar.getBoundingClientRect().height) : 56;
    var dark = document.documentElement.getAttribute("data-theme") === "dark";

    hero.setAttribute("data-k-intro-playing", "");
    document.body.setAttribute("data-k-intro-active", "");
    curtain.hidden = false;
    curtain.style.opacity = "1";
    curtain.appendChild(floatTitle);
    curtain.appendChild(floatLead);

    var words = Array.prototype.map.call(
      curtain.querySelectorAll("[data-k-intro-word]"),
      function (el, idx) {
        el.style.removeProperty("transform");
        var r = el.getBoundingClientRect();
        var right = el.getAttribute("data-intro-direction") === "right";
        return {
          el: el,
          delay: idx * 65,
          startX: right ? (-r.right - 40) : (vw - r.left + 40),
          driftX: right ? (vw * 0.045) : (-vw * 0.045),
          exitX: right ? (vw - r.left + vw * 0.08) : (-r.right - vw * 0.08)
        };
      }
    );

    var done = false;
    var settled = false;
    var topbarCleared = false;
    var startTs = null;
    var framesRun = 0;
    var rafId = 0;

    function clearTopbar() {
      if (topbarCleared) return;
      topbarCleared = true;
      if (topbar) {
        topbar.style.removeProperty("opacity");
        topbar.style.removeProperty("transform");
        topbar.style.removeProperty("pointer-events");
      }
    }

    function finish() {
      if (done) return;
      done = true;
      if (rafId) cancelAnimationFrame(rafId);
      clearTimeout(safetyTimer);
      window.removeEventListener("scroll", onScroll);
      window.removeEventListener("resize", finish);
      document.removeEventListener("keydown", onKey);
      if (floatTitle.parentNode) floatTitle.parentNode.removeChild(floatTitle);
      if (floatLead.parentNode) floatLead.parentNode.removeChild(floatLead);
      curtain.hidden = true;
      curtain.style.removeProperty("opacity");
      hero.removeAttribute("data-k-intro-playing");
      if (framesRun > 2) {
        hero.setAttribute("data-k-intro-settled", "");
      }
      document.body.removeAttribute("data-k-intro-active");
      clearTopbar();
      activeIntroCancel = null;
      document.dispatchEvent(new CustomEvent("klang:intro-done"));
    }

    function onScroll() {
      if (window.scrollY > 24) finish();
    }
    function onKey(e) {
      if (e.key === "Escape" || e.key === "Tab") finish();
    }
    window.addEventListener("scroll", onScroll, { passive: true });
    window.addEventListener("resize", finish, { passive: true });
    document.addEventListener("keydown", onKey);
    var safetyTimer = setTimeout(finish, TOTAL_MS + 360);
    activeIntroCancel = finish;

    function tick(now) {
      if (done) return;
      if (startTs === null) startTs = now;
      framesRun++;
      var elapsed = Math.max(0, now - startTs);
      if (elapsed >= TOTAL_MS) {
        finish();
        return;
      }

      var guideFade = 1 - easeOutCubic((elapsed - EXTRUDE_AT) / 220);
      if (guideFade > 0.001 || elapsed < EXTRUDE_AT + 240) {
        for (var i = 0; i < guidePaths.length; i++) {
          var gp = guidePaths[i];
          if (gp.settled) continue;
          var gDelay = i * 14;
          if (elapsed < gDelay) continue;
          var p = easeOutCubic((elapsed - gDelay) / 640);
          var ga = easeOutCubic((elapsed - gDelay) / 90) * 0.9 * guideFade;
          gp.el.setAttribute("style", "opacity:" + ga.toFixed(3) + ";stroke-dashoffset:" + (1 - p).toFixed(4));
          if (guideFade <= 0.001) gp.settled = true;
        }
      }

      for (var j = 0; j < outlinePaths.length; j++) {
        var op = outlinePaths[j];
        if (op.settled) continue;
        var oDelay = Math.min(56, j * 22);
        if (elapsed < oDelay) continue;
        var opP = easeInOut((elapsed - oDelay) / (DRAW_END - oDelay));
        var opA = easeOutCubic((elapsed - oDelay) / 85);
        op.el.setAttribute("style", "opacity:" + opA.toFixed(3) + ";stroke-dashoffset:" + (1 - opP).toFixed(4));
        if (opP >= 0.999 && opA >= 0.999) op.settled = true;
      }

      for (var w = 0; w < words.length; w++) {
        var ws = words[w];
        var arriveEnd = ws.delay + 540;
        var tx;
        if (elapsed <= arriveEnd) {
          tx = ws.startX * (1 - easeOutQuart((elapsed - ws.delay) / 540));
        } else if (elapsed <= HANDOFF_AT) {
          tx = ws.driftX * clamp01((elapsed - arriveEnd) / Math.max(1, HANDOFF_AT - arriveEnd));
        } else {
          tx = ws.driftX + (ws.exitX - ws.driftX) * easeInCubic((elapsed - HANDOFF_AT) / 560);
        }
        ws.el.style.transform = "translate3d(" + tx.toFixed(2) + "px,0,0)";
      }

      var ext = easeOutCubic((elapsed - EXTRUDE_AT) / EXTRUDE_DUR);
      baseGroup.setAttribute(
        "style",
        "opacity:" + (ext * 0.92).toFixed(3) + ";transform:translate3d(" + (EXTRUDE_DX * ext).toFixed(2) + "px," + (EXTRUDE_DY * ext).toFixed(2) + "px,0)"
      );
      edgesGroup.setAttribute(
        "style",
        "opacity:" + (ext * 0.84).toFixed(3) + ";stroke-dashoffset:" + (1 - ext).toFixed(4)
      );

      var stageOut = easeOutCubic((elapsed - (HANDOFF_AT - 30)) / 340);
      var stageScale = 1 + ext * 0.032 - stageOut * 0.085;
      var stageY = -50 - stageOut * 12;
      stage.style.transform = "translate3d(-50%," + stageY.toFixed(2) + "%,0) scale(" + stageScale.toFixed(4) + ")";
      stage.style.opacity = (1 - stageOut).toFixed(3);

      var appear = easeOutCubic((elapsed - EXTRUDE_AT) / 260);
      var moveP = easeMove((elapsed - HANDOFF_AT) / MOVE_DUR);
      var colorP = easeInOut((elapsed - HANDOFF_AT) / MOVE_DUR);

      floatTitle.style.opacity = appear.toFixed(3);
      floatTitle.style.transform = "translate3d(0," + (titleDeltaY * (1 - moveP)).toFixed(2) + "px,0)";
      var toInk = dark ? 250 : 9;
      var titleRgb = "rgb(" + lerpU8(245, toInk, colorP) + "," + lerpU8(247, toInk, colorP) + "," + lerpU8(250, toInk + (dark ? 0 : 2), colorP) + ")";
      floatTitle.style.color = titleRgb;
      if (floatPrefix) floatPrefix.style.color = titleRgb;

      floatLead.style.opacity = appear.toFixed(3);
      floatLead.style.transform = "translate3d(0," + (leadDeltaY * (1 - moveP)).toFixed(2) + "px,0)";
      var lr = dark ? 161 : 82;
      floatLead.style.color = "rgb(" + lerpU8(216, lr, colorP) + "," + lerpU8(220, lr, colorP) + "," + lerpU8(228, lr + 8, colorP) + ")";

      var bgTo = dark ? 0 : 255;
      backdrop.style.backgroundColor = "rgb(" + lerpU8(23, bgTo, colorP) + "," + lerpU8(23, bgTo, colorP) + "," + lerpU8(23, bgTo, colorP) + ")";

      if (elapsed >= HANDOFF_AT + 540) {
        clearTopbar();
      } else if (topbar) {
        var barP = easeOutCubic((elapsed - HANDOFF_AT) / 540);
        topbar.style.opacity = barP.toFixed(3);
        topbar.style.transform = "translate3d(0," + (-(topbarH + 16) * (1 - barP)).toFixed(2) + "px,0)";
        topbar.style.pointerEvents = "none";
      }

      if (elapsed >= HANDOFF_END) {
        if (!settled) {
          settled = true;
          hero.removeAttribute("data-k-intro-playing");
          hero.setAttribute("data-k-intro-settled", "");
          document.body.removeAttribute("data-k-intro-active");
        }
        var cAlpha = 1 - easeInOut((elapsed - HANDOFF_END) / REVEAL_DUR);
        curtain.style.opacity = cAlpha.toFixed(3);
      }

      rafId = requestAnimationFrame(tick);
    }

    window.__kStepIntroAt = function (ms) {
      if (done) return false;
      if (rafId) {
        cancelAnimationFrame(rafId);
        rafId = 0;
      }
      clearTimeout(safetyTimer);
      startTs = 0;
      tick(ms);
      if (rafId) {
        cancelAnimationFrame(rafId);
        rafId = 0;
      }
      return true;
    };

    tick(window.performance ? performance.now() : 0);
    return true;
  }

  // ---------- KUI GradientFloor (`流光底幕`) Backdrop — Aurora Emerald / Cerulean / Violet ----------
  function initOptics() {
    var canvas = document.querySelector("[data-k-optics]");
    var hero = document.querySelector(".k-cover");
    if (!canvas || !hero || !canvas.getContext) return;
    var ctx = canvas.getContext("2d");
    if (!ctx) return;

    var TEX_W = 128;
    var TEX_H = 76;
    var PAD_X = 16;
    var PAD_Y = 12;
    var GW = TEX_W + 2 * PAD_X;
    var GH = TEX_H + 2 * PAD_Y;
    var CYCLE_MS = 6800;
    var TAU = Math.PI * 2;
    var INV_SQRT3 = 0.57735026;

    // Distinct Aurora palette for K Language: Mint-Emerald (#00E0A4) -> Cerulean (#0088FF) -> Royal Violet (#7C3AED)
    var STOPS = [
      [0.0, 224 / 255, 164 / 255],
      [0.0, 136 / 255, 1.0],
      [124 / 255, 58 / 255, 237 / 255]
    ];

    canvas.width = TEX_W;
    canvas.height = TEX_H;

    var colorBuf = new Float32Array(GW * GH * 4);
    var colorTmp = new Float32Array(GW * GH * 4);
    var lightBuf = new Float32Array(GW * GH);
    var lightTmp = new Float32Array(GW * GH);
    var imgData = ctx.createImageData(TEX_W, TEX_H);
    var rgba = imgData.data;
    var topC = new Float32Array(GW);
    var topL = new Float32Array(GW);

    var inView = true;
    var raf = 0;
    var startMs = null;
    var lastPaintMs = 0;
    var cachedAspect = 0.42;

    function refreshAspect() {
      var r = canvas.getBoundingClientRect();
      if (r.width > 1 && r.height > 1) {
        cachedAspect = Math.max(0.24, Math.min(0.85, r.height / r.width));
      } else {
        cachedAspect = 0.42;
      }
    }

    function smoothThreePhase(t, p33, p66) {
      var s = Math.sin(t * TAU);
      var c = Math.cos(t * TAU);
      function interp(y0, y1, y2) {
        var a0 = (y0 + y1 + y2) / 3;
        var a1 = y0 - a0;
        var b1 = (y1 - y2) * INV_SQRT3;
        return a0 + a1 * c + b1 * s;
      }
      return [
        interp(0, p33[0], p66[0]),
        interp(0, p33[1], p66[1]),
        interp(1, p33[2], p66[2]),
        interp(1, p33[3], p66[3])
      ];
    }

    function crestYLayer0(svgX, crests) {
      if (svgX < 291.3 || svgX > 3155.8) return -1e9;
      var yA = crests[0], yB = crests[1], yC = crests[2], yD = crests[3], yE = crests[4];
      if (svgX <= 926.8) {
        var u = clamp01((svgX - 291.3) / (926.8 - 291.3));
        var inv = 1 - u;
        return inv * inv * inv * yB
          + 3 * inv * inv * u * (yB + 6)
          + 3 * inv * u * u * yA
          + u * u * u * yA;
      }
      if (svgX <= 1230.8) return yA;
      if (svgX <= 1510.8) return yA + (yE - yA) * ((svgX - 1230.8) / (1510.8 - 1230.8));
      if (svgX <= 1898.8) return yE;
      if (svgX <= 2189.3) return yE + (yD - yE) * ((svgX - 1898.8) / (2189.3 - 1898.8));
      if (svgX <= 2493.8) return yD;
      return yD + (yC - yD) * ((svgX - 2493.8) / (3155.8 - 2493.8));
    }

    function blurPlanar4(buf, scratch, w, h, sigmaX, sigmaY) {
      var rx = Math.max(1, Math.min(w >> 1, Math.round(sigmaX * 0.90)));
      var ry = Math.max(1, Math.min(h >> 1, Math.round(sigmaY * 0.90)));
      var invX = 1 / (2 * rx + 1);
      var invY = 1 / (2 * ry + 1);
      for (var pass = 0; pass < 3; pass++) {
        for (var y = 0; y < h; y++) {
          var row = y * w * 4;
          var a0 = 0, a1 = 0, a2 = 0, a3 = 0;
          for (var i = 0; i <= rx; i++) {
            a0 += buf[row]; a1 += buf[row + 1]; a2 += buf[row + 2]; a3 += buf[row + 3];
          }
          for (var j = 1; j <= rx; j++) {
            var sx = (y * w + Math.min(w - 1, j)) * 4;
            a0 += buf[sx]; a1 += buf[sx + 1]; a2 += buf[sx + 2]; a3 += buf[sx + 3];
          }
          for (var x = 0; x < w; x++) {
            var idx = (y * w + x) * 4;
            scratch[idx] = a0 * invX;
            scratch[idx + 1] = a1 * invX;
            scratch[idx + 2] = a2 * invX;
            scratch[idx + 3] = a3 * invX;
            var rem = (y * w + Math.max(0, x - rx)) * 4;
            var add = (y * w + Math.min(w - 1, x + rx + 1)) * 4;
            a0 += buf[add] - buf[rem];
            a1 += buf[add + 1] - buf[rem + 1];
            a2 += buf[add + 2] - buf[rem + 2];
            a3 += buf[add + 3] - buf[rem + 3];
          }
        }
        for (var cx = 0; cx < w; cx++) {
          var b0 = 0, b1 = 0, b2 = 0, b3 = 0;
          var topIdx = cx * 4;
          for (var p = 0; p <= ry; p++) {
            b0 += scratch[topIdx]; b1 += scratch[topIdx + 1]; b2 += scratch[topIdx + 2]; b3 += scratch[topIdx + 3];
          }
          for (var q = 1; q <= ry; q++) {
            var sy = (Math.min(h - 1, q) * w + cx) * 4;
            b0 += scratch[sy]; b1 += scratch[sy + 1]; b2 += scratch[sy + 2]; b3 += scratch[sy + 3];
          }
          for (var cy = 0; cy < h; cy++) {
            var outIdx = (cy * w + cx) * 4;
            buf[outIdx] = b0 * invY;
            buf[outIdx + 1] = b1 * invY;
            buf[outIdx + 2] = b2 * invY;
            buf[outIdx + 3] = b3 * invY;
            var remY = (Math.max(0, cy - ry) * w + cx) * 4;
            var addY = (Math.min(h - 1, cy + ry + 1) * w + cx) * 4;
            b0 += scratch[addY] - scratch[remY];
            b1 += scratch[addY + 1] - scratch[remY + 1];
            b2 += scratch[addY + 2] - scratch[remY + 2];
            b3 += scratch[addY + 3] - scratch[remY + 3];
          }
        }
      }
    }

    function blurPlanar1(buf, scratch, w, h, sigmaX, sigmaY) {
      var rx = Math.max(1, Math.min(w >> 1, Math.round(sigmaX * 0.90)));
      var ry = Math.max(1, Math.min(h >> 1, Math.round(sigmaY * 0.90)));
      var invX = 1 / (2 * rx + 1);
      var invY = 1 / (2 * ry + 1);
      for (var pass = 0; pass < 3; pass++) {
        for (var y = 0; y < h; y++) {
          var row = y * w;
          var acc = 0;
          for (var i = 0; i <= rx; i++) acc += buf[row];
          for (var j = 1; j <= rx; j++) acc += buf[row + Math.min(w - 1, j)];
          for (var x = 0; x < w; x++) {
            scratch[row + x] = acc * invX;
            acc += buf[row + Math.min(w - 1, x + rx + 1)] - buf[row + Math.max(0, x - rx)];
          }
        }
        for (var cx = 0; cx < w; cx++) {
          var accY = 0;
          for (var p = 0; p <= ry; p++) accY += scratch[cx];
          for (var q = 1; q <= ry; q++) accY += scratch[Math.min(h - 1, q) * w + cx];
          for (var cy = 0; cy < h; cy++) {
            buf[cy * w + cx] = accY * invY;
            accY += scratch[Math.min(h - 1, cy + ry + 1) * w + cx] - scratch[Math.max(0, cy - ry) * w + cx];
          }
        }
      }
    }

    function sampleGrad(svgY) {
      var g = clamp01((svgY - 423.3) / (894.3 - 423.3));
      var c0 = STOPS[0], c1 = STOPS[1], c2 = STOPS[2];
      if (g <= 0.302885) {
        var u = g / 0.302885;
        return [c0[0] + (c1[0] - c0[0]) * u, c0[1] + (c1[1] - c0[1]) * u, c0[2] + (c1[2] - c0[2]) * u];
      }
      if (g <= 0.673077) {
        var v = (g - 0.302885) / (0.673077 - 0.302885);
        return [c1[0] + (c2[0] - c1[0]) * v, c1[1] + (c2[1] - c1[1]) * v, c1[2] + (c2[2] - c1[2]) * v];
      }
      return c2;
    }

    function renderFloor(phase) {
      var contW = 2200;
      var contH = contW * cachedAspect;
      var crests, driftC, driftL;

      if (phase < 0) {
        crests = [583.4, 389.3, 456.3, 587.8, 318.8];
        driftC = [0, 0, 1, 1];
        driftL = [0, 0, 1, 1];
      } else {
        var shifted = (phase + 0.55) % 1;
        var a = shifted * TAU;
        crests = [
          565.65 + 79.55 * Math.sin(a - 0.52),
          291.70 + 109.60 * Math.sin(a + 2.25),
          361.45 + 109.85 * Math.sin(a - 1.38),
          565.40 + 79.60 * Math.sin(a + 3.10),
          429.30 + 109.50 * Math.sin(a + 1.18)
        ];
        driftC = smoothThreePhase(shifted, [-120, -20, 1.05, 1.08], [100, 12, 0.98, 0.96]);
        driftL = smoothThreePhase(shifted, [-100, -10, 1.03, 1.00], [85, 10, 0.98, 0.94]);
      }

      colorBuf.fill(0);
      lightBuf.fill(0);

      var cLeft = -581.3;
      var cTop = contH - 738.3;
      var cOx = cLeft + 3447.1 * 0.5;
      var cOy = cTop + 1514.1 * 0.7;

      var lLeft = -310.5;
      var lTop = contH - 523.5;
      var lOx = lLeft + 2904.96 * 0.5;
      var lOy = lTop + 1275.97 * 0.7;
      var lScale = 3447.1 / 2904.96;

      for (var gx = 0; gx < GW; gx++) {
        var u = (gx - PAD_X + 0.5) / TEX_W;
        var cx = u * contW;
        var lx0 = cOx + (cx - driftC[0] - cOx) / driftC[2] - cLeft;
        topC[gx] = crestYLayer0(lx0, crests);
        var lx1 = (lOx + (cx - driftL[0] - lOx) / driftL[2] - lLeft) * lScale;
        topL[gx] = crestYLayer0(lx1, crests);
      }

      var dy0 = Math.max(1, Math.abs(contH / TEX_H / driftC[3]));
      var dy1 = Math.max(1, Math.abs((contH / TEX_H / driftL[3]) * lScale));

      for (var gy = 0; gy < GH; gy++) {
        var v = (gy - PAD_Y + 0.5) / TEX_H;
        var cy = v * contH;
        var ly0 = cOy + (cy - driftC[1] - cOy) / driftC[3] - cTop;
        var ly1 = (lOy + (cy - driftL[1] - lOy) / driftL[3] - lTop) * lScale;
        var botCov0 = clamp01((1222.8 - ly0) / dy0 + 0.5);
        var botCov1 = clamp01((1222.8 - ly1) / dy1 + 0.5);
        var rgb = sampleGrad(ly0);
        var row = gy * GW;

        for (var col = 0; col < GW; col++) {
          if (botCov0 > 0 && topC[col] > -1e8) {
            var cov0 = clamp01((ly0 - topC[col]) / dy0 + 0.5) * botCov0;
            if (cov0 > 0) {
              var ci = (row + col) * 4;
              colorBuf[ci] = rgb[0] * cov0;
              colorBuf[ci + 1] = rgb[1] * cov0;
              colorBuf[ci + 2] = rgb[2] * cov0;
              colorBuf[ci + 3] = cov0;
            }
          }
          if (botCov1 > 0 && topL[col] > -1e8) {
            var cov1 = clamp01((ly1 - topL[col]) / dy1 + 0.5) * botCov1;
            if (cov1 > 0) {
              lightBuf[row + col] = 0.80 * cov1;
            }
          }
        }
      }

      var pxPerUnitX = TEX_W / contW;
      var pxPerUnitY = TEX_H / contH;
      blurPlanar4(colorBuf, colorTmp, GW, GH, 145.65 * pxPerUnitX, 145.65 * pxPerUnitY);
      blurPlanar1(lightBuf, lightTmp, GW, GH, 122.74 * pxPerUnitX, 122.74 * pxPerUnitY);

      var bg = document.documentElement.getAttribute("data-theme") === "dark" ? 0 : 1;
      for (var y = 0; y < TEX_H; y++) {
        for (var x = 0; x < TEX_W; x++) {
          var src = (y + PAD_Y) * GW + (x + PAD_X);
          var src4 = src * 4;
          var pr = colorBuf[src4];
          var pg = colorBuf[src4 + 1];
          var pb = colorBuf[src4 + 2];
          var ca = clamp01(colorBuf[src4 + 3]);
          var la = clamp01(lightBuf[src]);
          var dst = (y * TEX_W + x) * 4;
          rgba[dst] = Math.round(clamp01(bg * (1 - ca) + pr + la) * 255);
          rgba[dst + 1] = Math.round(clamp01(bg * (1 - ca) + pg + la) * 255);
          rgba[dst + 2] = Math.round(clamp01(bg * (1 - ca) + pb + la) * 255);
          rgba[dst + 3] = 255;
        }
      }

      ctx.putImageData(imgData, 0, 0);
      canvas.hidden = false;
    }

    function drawFrame(now) {
      raf = 0;
      var reduced = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
      if (reduced) {
        renderFloor(-1);
        return;
      }
      if (!inView || document.hidden || hero.hasAttribute("data-k-intro-playing")) return;
      if (startMs === null) startMs = now;
      if (lastPaintMs === 0 || now - lastPaintMs >= 42) {
        lastPaintMs = now;
        renderFloor(((now - startMs) % CYCLE_MS) / CYCLE_MS);
      }
      raf = requestAnimationFrame(drawFrame);
    }

    function kick() {
      if (document.hidden) {
        renderFloor(0.18);
        return;
      }
      if (!raf && inView) {
        raf = requestAnimationFrame(drawFrame);
      }
    }

    // Paint initial frame immediately so first paint & theme toggle are instant
    canvas.hidden = false;
    refreshAspect();
    renderFloor(window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches ? -1 : 0.18);

    if ("IntersectionObserver" in window) {
      var io = new IntersectionObserver(function (entries) {
        inView = !!(entries[0] && entries[0].isIntersecting);
        if (inView) kick();
      }, { threshold: 0.05 });
      io.observe(hero);
    }

    if ("MutationObserver" in window) {
      var mo = new MutationObserver(function () {
        lastPaintMs = 0;
        var now = window.performance ? performance.now() : 0;
        renderFloor(startMs === null ? 0.18 : (((now - startMs) % CYCLE_MS) / CYCLE_MS));
      });
      mo.observe(document.documentElement, { attributes: true, attributeFilter: ["data-theme"] });
    }

    window.addEventListener("resize", function () {
      refreshAspect();
      lastPaintMs = 0;
      kick();
    }, { passive: true });

    document.addEventListener("klang:intro-done", kick);
    document.addEventListener("visibilitychange", kick);
    kick();
  }

  // ---------- 3D Target Reel (Auto-Play + Click) + Hero Command Dock ----------
  function initHeroReelAndCmds() {
    var hero = document.querySelector(".k-cover");
    var reel = document.querySelector("[data-k-reel]");
    var tickets = document.querySelectorAll(".k-ticket");
    var cmdTabs = document.querySelectorAll(".k-cmd-tab");
    var cmdCode = document.getElementById("k-hero-cmd");
    var cmdCopy = document.getElementById("k-hero-cmd-copy");
    var agentCopy = document.getElementById("k-hero-agent-copy");

    var modes = ["cncf", "krun", "raft"];
    var curIdx = 0;
    var reelHovered = false;
    var heroVisible = true;
    var autoTimer = null;

    function setTargetMode(mode, syncCmd) {
      var idx = modes.indexOf(mode);
      if (idx === -1) idx = 0;
      curIdx = idx;

      tickets.forEach(function (tk) {
        var m = tk.getAttribute("data-target-mode");
        var mIdx = modes.indexOf(m);
        var rel = (mIdx - curIdx + 3) % 3;
        var slot = rel === 0 ? 0 : (rel === 1 ? 1 : -1);
        tk.setAttribute("data-slot", String(slot));
      });

      if (syncCmd && cmdTabs.length && cmdCode) {
        for (var i = 0; i < cmdTabs.length; i++) {
          if (cmdTabs[i].getAttribute("data-cmd-target") === mode) {
            cmdTabs.forEach(function (t) { t.setAttribute("aria-selected", "false"); });
            cmdTabs[i].setAttribute("aria-selected", "true");
            cmdCode.textContent = cmdTabs[i].getAttribute("data-cmd") || "";
            break;
          }
        }
      }
    }

    function scheduleAuto() {
      clearInterval(autoTimer);
      if (!tickets.length) return;
      if (window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches) return;
      autoTimer = setInterval(function () {
        if (document.hidden || !heroVisible || reelHovered) return;
        if (hero && hero.hasAttribute("data-k-intro-playing")) return;
        setTargetMode(modes[(curIdx + 1) % modes.length], false);
      }, 3250);
    }

    if (reel) {
      reel.addEventListener("click", function () {
        setTargetMode(modes[(curIdx + 1) % modes.length], true);
        scheduleAuto();
      });
      reel.addEventListener("keydown", function (e) {
        if (e.key === "Enter" || e.key === " ") {
          e.preventDefault();
          setTargetMode(modes[(curIdx + 1) % modes.length], true);
          scheduleAuto();
        }
      });
      reel.addEventListener("pointerenter", function () { reelHovered = true; });
      reel.addEventListener("pointerleave", function () { reelHovered = false; });
    }

    if (hero && "IntersectionObserver" in window) {
      var io = new IntersectionObserver(function (entries) {
        heroVisible = !!(entries[0] && entries[0].isIntersecting);
      }, { threshold: 0.05 });
      io.observe(hero);
    }

    cmdTabs.forEach(function (tab) {
      tab.addEventListener("click", function () {
        cmdTabs.forEach(function (t) { t.setAttribute("aria-selected", "false"); });
        tab.setAttribute("aria-selected", "true");
        if (cmdCode) cmdCode.textContent = tab.getAttribute("data-cmd") || "";
        var tgt = tab.getAttribute("data-cmd-target");
        if (tgt) {
          setTargetMode(tgt, false);
          scheduleAuto();
        }
      });
    });

    if (cmdCopy && cmdCode) {
      cmdCopy.addEventListener("click", function () {
        copyText(
          cmdCode.textContent.trim(),
          cmdCopy,
          isZh() ? "终端命令已复制 · 可直接粘贴运行" : "Command copied · ready in terminal"
        );
      });
    }

    if (agentCopy) {
      agentCopy.addEventListener("click", function () {
        copyText(
          agentCopy.getAttribute("data-copy") || "",
          agentCopy,
          isZh() ? "Agent 提示词已复制 · 粘贴给编程助手即可" : "Agent prompt copied · paste into your coding agent"
        );
      });
    }

    scheduleAuto();
  }

  // ---------- 01: Interactive K3s Live Typing Showcase & Architecture Workbench ----------
  function initLiveStudio() {
    var zh = isZh();
    function escHtml(s) {
      return String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
    }

    var HL_KW = new Set([
      "k3s", "kubectl", "make", "sha256sum", "sudo", "sh", "curl", "cat", "chmod",
      "fn", "let", "var", "const", "if", "else", "return", "defer", "namespace", "import",
      "ensures", "requires", "bool", "i64", "u8", "true", "false", "server", "etcd-snapshot",
      "check-config", "doctor", "secrets-encrypt", "apply", "get", "export"
    ]);
    var HL_TY = new Set([
      "RaftState", "PodSecurityPosture", "SpecResult", "ConfigMap", "DaemonSet", "Pod",
      "LEADER", "FOLLOWER", "QUORUM", "PASS", "PROVED"
    ]);
    var HL_RE = /(\/\/.*$|#.*$|"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|\$[A-Za-z_][A-Za-z0-9_]*|--?[A-Za-z][A-Za-z0-9-]*|\b\d+(?:\.\d+)?(?:MiB|GiB|KB|ms|s|x)?\b|\b[A-Za-z_][A-Za-z0-9_-]*\b)/g;

    function highlightLine(raw) {
      if (/^\s*(\/\/|#)/.test(raw)) return '<span class="co">' + escHtml(raw) + "</span>";
      var out = "", last = 0, m;
      HL_RE.lastIndex = 0;
      while ((m = HL_RE.exec(raw)) !== null) {
        if (m.index > last) out += escHtml(raw.slice(last, m.index));
        var tok = m[0];
        if (tok.startsWith("//") || tok.startsWith("#")) out += '<span class="co">' + escHtml(tok) + "</span>";
        else if (tok.startsWith('"') || tok.startsWith("'")) out += '<span class="st">' + escHtml(tok) + "</span>";
        else if (tok.startsWith("$")) out += '<span class="cn">' + escHtml(tok) + "</span>";
        else if (tok.startsWith("-")) out += '<span class="bu">' + escHtml(tok) + "</span>";
        else if (/^\d/.test(tok)) out += '<span class="dv">' + escHtml(tok) + "</span>";
        else if (HL_KW.has(tok)) out += '<span class="kw">' + escHtml(tok) + "</span>";
        else if (HL_TY.has(tok)) out += '<span class="dt">' + escHtml(tok) + "</span>";
        else out += escHtml(tok);
        last = HL_RE.lastIndex;
      }
      if (last < raw.length) out += escHtml(raw.slice(last));
      return out;
    }
    function highlightCode(raw) {
      return String(raw).split("\n").map(highlightLine).join("\n");
    }

    // --- A. 5-Scenario Live Typing Showcase (1:1 with KAct) ---
    var typeCodeEl = document.getElementById("k-type-code");
    if (typeCodeEl) {
      var gutterEl = document.getElementById("k-type-gutter");
      var caretEl = document.getElementById("k-type-caret");
      var fileEl = document.getElementById("k-type-filename");
      var tagEl = document.getElementById("k-type-lang-tag");
      var cmdEl = document.getElementById("k-type-cmd");
      var verdictEl = document.getElementById("k-type-verdict");
      var termEl = document.getElementById("k-type-term-out");
      var descEl = document.getElementById("k-type-desc");
      var chipsEl = document.getElementById("k-type-chips");
      var typeTabs = Array.prototype.slice.call(document.querySelectorAll(".k-type-tab"));

      var CHAPTERS = {
        single: {
          file: "k3s-server.sh", langLabel: zh ? "Shell · 单机秒启" : "Shell · Instant Server",
          cmd: "$ k3s server --data-dir /var/lib/k3s-k",
          verdict: zh ? "104.9 ms 就绪" : "READY IN 104.9 ms",
          code: [
            "# 单个 10.3 MiB 纯 K 二进制，免装 Docker / etcd / OpenSSL",
            "k3s server \\",
            "  --data-dir /var/lib/k3s-k \\",
            "  --https-listen-port 6443",
            "",
            "# 直接使用标准 kubectl 连接并部署工作负载",
            "export KUBECONFIG=/var/lib/k3s-k/k3s.yaml",
            "kubectl get nodes,pods -A",
            "kubectl create deployment web --image=nginx:alpine --replicas=3"
          ].join("\n"),
          term: [
            { cls: "k-term-dim", txt: "[00:00.01] SQLite WAL + 纯 K TLS 1.3 (ECDSA P-256) 初始化完成" },
            { cls: "k-term-ok",  txt: "[00:00.06] ✓ 嵌入式 krun://2.2.0-k 零虚拟化运行时就绪" },
            { cls: "k-term-ok",  txt: "[00:00.10] ✓ HTTPS /api/v1 就绪 (冷启动 104.9 ms · 空闲 12.1 MiB PSS)" },
            { cls: "k-term-ok",  txt: "[kubectl]  node/k3s-1   Ready   control-plane   v1.37.10+k3s1" },
            { cls: "k-term-ok",  txt: "[kubectl]  deployment.apps/web created (3/3 pods Running)" }
          ],
          desc: zh
            ? "无需配置外置 etcd 或容器守护进程，执行 `k3s server` 在 104.9 ms 内拉起完整 Kubernetes 控制面，空闲内存低至 12.1 MiB。"
            : "Start a full Kubernetes control plane in 104.9 ms with `k3s server` at 12.1 MiB idle PSS — zero external etcd or Docker required.",
          chips: zh ? ["10.3 MiB 单二进制", "104.9 ms 冷启", "12.1 MiB 空闲", "462/462 兼容"] : ["10.3 MiB Binary", "104.9 ms Boot", "12.1 MiB Idle", "462/462 CNCF"]
        },
        ha: {
          file: "ha-cluster.sh", langLabel: zh ? "Shell · 3 节点 HA" : "Shell · 3-Node Raft HA",
          cmd: "$ k3s server --cluster-init --node s1 --bind-address 10.0.0.1",
          verdict: zh ? "10/10 强杀 0 丢写" : "10/10 FAILOVER · 0 LOSS",
          code: [
            "# 节点 1：初始化内置 3 节点 Raft 强一致集群（零外置 etcd）",
            "k3s server --cluster-init --node s1 --bind-address 10.0.0.1",
            "",
            "# 节点 2 & 3：通过共享 Token 与控制面地址加入仲裁组",
            "k3s server --node s2 --server https://10.0.0.1:6443 --token \"$TOKEN\"",
            "k3s server --node s3 --server https://10.0.0.1:6443 --token \"$TOKEN\"",
            "",
            "# 容灾实测：连续 10 轮 kill -9 强杀当前 Leader",
            "kill -9 \"$(pgrep -f 'node s1')\" && kubectl create cm after-kill"
          ].join("\n"),
          term: [
            { cls: "k-term-dim", txt: "[Raft]  s1 (Leader) 被 SIGKILL 强杀 → s2/s3 触发 PreVote 选主" },
            { cls: "k-term-ok",  txt: "[4.22s] ✓ 新 Leader s2 当选并开放多数派仲裁写 (最坏 4.76 s)" },
            { cls: "k-term-ok",  txt: "[校验]  10 轮连续强杀累计 250 次已确认写入 0/250 丢失" },
            { cls: "k-term-ok",  txt: "[重入]  旧主 s1 恢复后 1.80 s 内自动降级 Follower 并追平日志" }
          ],
          desc: zh
            ? "内置纯 K Raft 共识与 PreVote 选举：多数派提交、少数派自动返回 HTTP 503 拒写防脑裂，10 轮连续强杀测试 0/250 写入丢失。"
            : "Built-in Pure-K Raft consensus with PreVote: majority commits and fail-closed HTTP 503 minority fencing passed 10/10 SIGKILL failovers with 0/250 write loss.",
          chips: zh ? ["零外置 etcd", "≤4.76 s 选主", "0/250 丢写", "503 防脑裂"] : ["Zero etcd", "≤4.76s Election", "0/250 Loss", "503 Split-Brain Guard"]
        },
        dr: {
          file: "backup-dr.sh", langLabel: zh ? "Shell · 加密与灾备" : "Shell · KEK & 217ms DR",
          cmd: "$ k3s etcd-snapshot save --snapshot-compress",
          verdict: zh ? "217 ms 全站恢复" : "217 ms FULL-SITE DR",
          code: [
            "# 1. 启用与数据目录物理分离的 0400 外置 KEK 密钥文件",
            "chmod 0400 /etc/k3s/secret-kek.key",
            "k3s secrets-encrypt rotate-keys --data-dir /var/lib/k3s-k",
            "",
            "# 2. 生成纯 K RFC 1952 gzip 在线热快照（支持 S3 SigV4 上传）",
            "k3s etcd-snapshot save --data-dir /var/lib/k3s-k --snapshot-compress",
            "",
            "# 3. 全站清盘后在全新目录毫秒级恢复并校验 Secret 明文",
            "k3s server --cluster-reset-restore-path snap.db.gz --data-dir /var/lib/k3s-dr"
          ].join("\n"),
          term: [
            { cls: "k-term-ok",  txt: "[KEK]   ✓ 外置密钥文件校验通过 (mode 0400, 位于 --data-dir 之外)" },
            { cls: "k-term-ok",  txt: "[Snap]  ✓ 纯 K gzip 压缩快照落盘完成 (SHA-256 校验通过)" },
            { cls: "k-term-ok",  txt: "[DR]    ✓ 全新目录 0.217 s 恢复完毕，ConfigMap/Secret/CRD 100% 一致" },
            { cls: "k-term-dim", txt: "[RPO]   RPO = 0 丢失 · 密钥在线轮转期间服务不中断" }
          ],
          desc: zh
            ? "Secret 静态加密密钥（KEK）与数据库目录物理隔离，支持在线密钥轮转、纯 K gzip 在线热快照与实测 217 ms 全站清盘恢复。"
            : "External KEK files stay isolated outside --data-dir with online key rotation, Pure-K gzip hot snapshots, and verified 217 ms full-site DR restore.",
          chips: zh ? ["外置 0400 KEK", "纯 K gzip 快照", "217 ms RTO", "RPO = 0"] : ["External 0400 KEK", "Pure-K gzip", "217 ms RTO", "RPO = 0"]
        },
        migrate: {
          file: "migrate-preflight.sh", langLabel: zh ? "Shell · 迁移预检" : "Shell · Migration Gate",
          cmd: "$ k3s check-config && k3s doctor",
          verdict: zh ? "15/15 负载无损对账" : "15/15 WORKLOAD PARITY",
          code: [
            "# 1. 从上游 Go K3s / K8s 导出清单并运行 Fail-Closed 兼容性预检",
            "k3s check-config --data-dir /var/lib/k3s-k",
            "k3s doctor",
            "",
            "# 2. 预检自动拦截 privileged:true / hostNetwork:true 宿主机逃逸",
            "# 3. 回放 15 类企业工作负载（RBAC / CRD / Secret / Deployment / Service）",
            "kubectl apply -f migrated-workloads.yaml",
            "kubectl get deploy,svc,crd,secrets -A"
          ].join("\n"),
          term: [
            { cls: "k-term-ok",  txt: "[预检]  ✓ 拦截 2 项不兼容特权配置 (privileged:true / hostNetwork:true)" },
            { cls: "k-term-ok",  txt: "[回放]  ✓ 15/15 兼容企业资源无损重建，校验和 100% 匹配" },
            { cls: "k-term-ok",  txt: "[健康]  ✓ k3s doctor 全绿 · 业务 HTTP 端点与 RBAC 鉴权一致" },
            { cls: "k-term-dim", txt: "[回滚]  保留原 Go K3s 快照与切换回滚闸口" }
          ],
          desc: zh
            ? "从上游 Go K3s 或 K8s 平滑切流前自动拦截特权逃逸项，并在全新纯 K 集群上无损回放 RBAC、CRD、Secret 与业务负载。"
            : "Automated fail-closed preflight flags privileged/hostNetwork workloads before replaying RBAC, CRDs, Secrets, and apps with 100% checksum parity.",
          chips: zh ? ["Fail-Closed 预检", "15/15 无损对账", "RBAC/CRD 完整", "保留回滚闸口"] : ["Fail-Closed Preflight", "15/15 Parity", "RBAC & CRDs", "Rollback Gate"]
        },
        verify: {
          file: "verify-release.sh", langLabel: zh ? "Shell · 证明与验签" : "Shell · Proofs & SBOM",
          cmd: "$ make K=k audit verify && sha256sum -c SHA256SUMS",
          verdict: zh ? "51 证明 + SBOM 全绿" : "51 PROOFS + SBOM PASS",
          code: [
            "# 1. 运行四层 DDD 架构审计与 51/51 禁用缓存原生 K 形式化证明",
            "make K=k audit verify check-start-recovery",
            "",
            "# 2. 核对官方 Linux x86_64 GA 发行归档与 CycloneDX 1.5 SBOM",
            "sha256sum -c SHA256SUMS",
            "k3s --version",
            "sudo sh ./install.sh server"
          ].join("\n"),
          term: [
            { cls: "k-term-ok",  txt: "[audit]  ✓ 38 模块四层 DDD 边界 & 6/6 反例变异体全部拦截" },
            { cls: "k-term-ok",  txt: "[verify] ✓ 51/51 原生 k verify 证明通过 (0 unknown) + 36 套 TLA+" },
            { cls: "k-term-ok",  txt: "[SBOM]   ✓ CycloneDX 1.5 (12 锁定纯 K 组件 · 0 vendor/ · 0 Go)" },
            { cls: "k-term-ok",  txt: "[SHA256] ✓ k3s-v1.37.10-linux-x64.tar.gz: OK" }
          ],
          desc: zh
            ? "发版前自动执行四层 DDD 审计、51/51 禁用缓存原生证明与 36 套 TLA+ 检验，随包附带 SHA256SUMS、CycloneDX 1.5 SBOM 与溯源声明。"
            : "Every release passes 4-layer DDD audits, 51/51 uncached native K proofs, 36 TLA+ models, SHA256SUMS, and CycloneDX 1.5 SBOM attestation.",
          chips: zh ? ["51/51 原生证明", "36 套 TLA+", "81.83% 覆盖率", "CycloneDX 1.5"] : ["51/51 Native Proofs", "36 TLA+ Specs", "81.83% Coverage", "CycloneDX 1.5"]
        }
      };

      var chKeys = Object.keys(CHAPTERS);
      var curChKey = "single", autoCycle = true, typeTimer = null, nextTimer = null;

      function finishChapter(ch) {
        typeCodeEl.innerHTML = highlightCode(ch.code);
        if (gutterEl) gutterEl.textContent = ch.code.split("\n").map(function (_, i) { return i + 1; }).join("\n");
        if (caretEl) caretEl.classList.add("is-done");
        if (tagEl) tagEl.textContent = ch.langLabel;
        if (verdictEl) verdictEl.textContent = ch.verdict;
        if (termEl) termEl.innerHTML = ch.term.map(function (l) { return '<span class="' + l.cls + '">' + escHtml(l.txt) + "</span>"; }).join("\n");
        if (autoCycle) {
          nextTimer = window.setTimeout(function () {
            startChapter(chKeys[(chKeys.indexOf(curChKey) + 1) % chKeys.length], false);
          }, 5800);
        }
      }

      function startChapter(key, instant) {
        window.clearInterval(typeTimer);
        window.clearTimeout(nextTimer);
        curChKey = CHAPTERS[key] ? key : "single";
        var ch = CHAPTERS[curChKey];
        typeTabs.forEach(function (t) {
          t.setAttribute("aria-pressed", t.getAttribute("data-type-chapter") === curChKey ? "true" : "false");
        });
        if (fileEl) fileEl.textContent = ch.file;
        if (cmdEl) cmdEl.textContent = ch.cmd;
        if (descEl) {
          descEl.innerHTML = escHtml(ch.desc).replace(/`([^`]+)`/g, '<code style="font:450 0.85em var(--mono);padding:0.1rem 0.32rem;border-radius:4px;background:var(--code-bg);border:1px solid var(--border-subtle);color:var(--ink);">$1</code>');
        }
        if (chipsEl) chipsEl.innerHTML = ch.chips.map(function (c) { return '<span class="k-type-chip">' + escHtml(c) + "</span>"; }).join("");
        if (instant || (window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches)) {
          finishChapter(ch);
          return;
        }
        if (caretEl) caretEl.classList.remove("is-done");
        if (tagEl) tagEl.textContent = zh ? "输入演示中…" : "typing…";
        if (verdictEl) verdictEl.textContent = zh ? "执行中…" : "running…";
        if (termEl) termEl.innerHTML = '<span class="k-term-dim">' + escHtml(ch.cmd) + "</span>";
        var pos = 0;
        typeTimer = window.setInterval(function () {
          pos = Math.min(ch.code.length, pos + 16);
          var slice = ch.code.slice(0, pos);
          typeCodeEl.innerHTML = highlightCode(slice);
          if (gutterEl) gutterEl.textContent = slice.split("\n").map(function (_, i) { return i + 1; }).join("\n");
          if (pos >= ch.code.length) {
            window.clearInterval(typeTimer);
            finishChapter(ch);
          }
        }, 22);
      }

      typeTabs.forEach(function (t) {
        t.addEventListener("click", function () { startChapter(t.getAttribute("data-type-chapter"), false); });
      });
      var replayBtn = document.getElementById("k-type-replay");
      if (replayBtn) replayBtn.addEventListener("click", function () { startChapter(curChKey, false); });
      var skipBtn = document.getElementById("k-type-skip");
      if (skipBtn) skipBtn.addEventListener("click", function () { startChapter(curChKey, true); });
      var autoBtn = document.getElementById("k-type-auto");
      if (autoBtn) {
        autoBtn.addEventListener("click", function () {
          autoCycle = !autoCycle;
          autoBtn.setAttribute("aria-pressed", String(autoCycle));
          if (!autoCycle) window.clearTimeout(nextTimer);
        });
      }
      startChapter("single", false);
    }

    // --- B. Interactive 4-Tab Architecture Workbench ---
    var wbTabs = Array.prototype.slice.call(document.querySelectorAll("[data-studio-tab]"));
    var wbPanes = Array.prototype.slice.call(document.querySelectorAll("[data-studio-pane]"));
    var wbBar = document.querySelector('[data-k-pill-bar="studio"]');
    wbTabs.forEach(function (tab) {
      tab.addEventListener("click", function () {
        var target = tab.getAttribute("data-studio-tab");
        wbTabs.forEach(function (t) { t.setAttribute("aria-pressed", t === tab ? "true" : "false"); });
        wbPanes.forEach(function (p) {
          if (p.getAttribute("data-studio-pane") === target) p.removeAttribute("hidden");
          else p.setAttribute("hidden", "");
        });
        if (wbBar) syncPillBar(wbBar, true);
      });
    });

    // Tab 1: Memory & Efficiency Visualizer
    var perfSteps = [
      {
        lineTag: zh ? "第 1 步 · 空闲常驻对比" : "step 1 · idle PSS", activeLine: 0,
        coreW: 14, walW: 0, podsW: 0, cursor: 16,
        readout: zh ? "纯 K 12.1 MiB vs Go 349.9 MiB" : "Pure-K 12.1 MiB vs Go 349.9 MiB",
        mem: "12.09 MiB", lat: "104.9 ms", ratio: zh ? "28.9× 更省" : "28.9× leaner",
        goBadge: zh ? "Go K3s 空闲 349.9 MiB / 冷启 2.04 s" : "Go K3s 349.9 MiB idle / 2.04 s boot",
        narr: zh ? "零 GC 与地址稳定数据栈让纯 K 控制面冷启仅 104.9 ms、空闲常驻 12.1 MiB PSS，不到 Go K3s 的 1/28。" : "Zero GC and address-stable data stacks boot Pure-K K3s in 104.9 ms at 12.1 MiB idle PSS — 29× leaner than Go K3s."
      },
      {
        lineTag: zh ? "第 2 步 · 250 QPS 混合写入" : "step 2 · 250 QPS mixed", activeLine: 1,
        coreW: 14, walW: 10, podsW: 0, cursor: 26,
        readout: zh ? "纯 K 18.7 MiB vs Go 509.1 MiB" : "Pure-K 18.7 MiB vs Go 509.1 MiB",
        mem: "18.73 MiB", lat: "P99 0.63 ms", ratio: zh ? "27.2× 内存" : "27.2× Mem",
        goBadge: zh ? "Go K3s 509.1 MiB / CPU 25.57 s" : "Go K3s 509.1 MiB / 25.57 s CPU",
        narr: zh ? "250 QPS 混合写入（10% 写）压测下，纯 K K3s 仅消耗 1.66 s CPU 与 18.73 MiB PSS，效率领先 15.4× CPU / 27.2× 内存。" : "At 250 QPS mixed load (10% writes), Pure-K K3s uses 1.66 s CPU and 18.73 MiB PSS — 15.4× CPU and 27.2× memory efficiency."
      },
      {
        lineTag: zh ? "第 3 步 · 100 并发真实 Pod" : "step 3 · 100-Pod burst", activeLine: 2,
        coreW: 14, walW: 10, podsW: 48, cursor: 74,
        readout: zh ? "100 Pod 仅 1.19 MiB/Pod · 0 泄漏" : "100 Pods · 1.19 MiB/Pod · 0 leaks",
        mem: "1.19 MiB/Pod", lat: "5.74 s 就绪", ratio: zh ? "0 FD 泄漏" : "0 FD leaks",
        goBadge: zh ? "传统 containerd + runc 守护进程叠加开销" : "Traditional containerd + runc daemon overhead",
        narr: zh ? "100 个真实 krun + knix 沙箱 Pod 并发拉起到全部返回唯一 HTTP 响应仅 5.74 s，3 轮中位内存仅 1.19 MiB/Pod，零孤儿进程。" : "100 concurrent krun + knix Pods reach live HTTP replies in 5.74 s at 1.19 MiB/Pod median with zero FD leaks or orphan processes."
      },
      {
        lineTag: zh ? "第 4 步 · AMD EPYC 32C 高并发读" : "step 4 · EPYC 32C read tail", activeLine: 3,
        coreW: 14, walW: 14, podsW: 0, cursor: 30,
        readout: zh ? "52,481 QPS / P99 0.991 ms" : "52,481 QPS / 0.991 ms P99",
        mem: "18.9 MiB", lat: "P99 0.99 ms", ratio: zh ? "53.2× 吞吐" : "53.2× QPS",
        goBadge: zh ? "Go K3s 仅 986 QPS / P99 54.77 ms" : "Go K3s 986 QPS / 54.77 ms P99",
        narr: zh ? "在 AMD EPYC 32 核 32 进程高并发读尾压测中，纯 K K3s 达到 52,481 QPS 且 P99 仅 0.991 ms（Go K3s 54.77 ms），全程零错误。" : "On AMD EPYC 32C process-32 read tail benchmarks, Pure-K K3s hits 52,481 QPS at 0.991 ms P99 vs Go K3s 986 QPS / 54.77 ms."
      }
    ];
    var perfIdx = 0;
    function renderPerf(i) {
      perfIdx = i;
      var s = perfSteps[i];
      document.querySelectorAll("[data-k3s-perf]").forEach(function (b) {
        b.setAttribute("aria-pressed", Number(b.getAttribute("data-k3s-perf")) === i ? "true" : "false");
      });
      document.querySelectorAll("#wb-perf-code .k-sim-line").forEach(function (l) {
        l.classList.toggle("is-active", Number(l.getAttribute("data-line")) === s.activeLine);
      });
      function setEl(id, fn) { var el = document.getElementById(id); if (el) fn(el); }
      setEl("wb-perf-line-tag", function (e) { e.textContent = s.lineTag; });
      setEl("wb-bar-core", function (e) { e.style.width = s.coreW + "%"; });
      setEl("wb-bar-wal", function (e) { e.style.width = s.walW + "%"; });
      setEl("wb-bar-pods", function (e) { e.style.width = s.podsW + "%"; });
      setEl("wb-perf-cursor", function (e) { e.style.left = s.cursor + "%"; });
      setEl("wb-perf-readout", function (e) { e.textContent = s.readout; });
      setEl("wb-stat-mem", function (e) { e.textContent = s.mem; });
      setEl("wb-stat-lat", function (e) { e.textContent = s.lat; });
      setEl("wb-stat-ratio", function (e) { e.textContent = s.ratio; });
      setEl("wb-go-badge", function (e) { e.textContent = s.goBadge; });
      setEl("wb-perf-narr", function (e) { e.textContent = s.narr; });
    }
    document.querySelectorAll("[data-k3s-perf]").forEach(function (b) {
      b.addEventListener("click", function () { renderPerf(Number(b.getAttribute("data-k3s-perf"))); });
    });
    var perfNext = document.getElementById("wb-perf-next");
    if (perfNext) perfNext.addEventListener("click", function () { renderPerf((perfIdx + 1) % perfSteps.length); });
    if (document.getElementById("wb-bar-core")) renderPerf(0);

    // Tab 2: 3-Node Raft Failover Inspector
    var RAFT_ACTIONS = {
      quorum: {
        node: "s1", pill: zh ? "多数派仲裁提交 (2/3)" : "Quorum Commit (2/3)", pillCls: "k-diag-pill--ok",
        detail: zh ? "3 节点集群写入需至少 2/3 节点确认后才提交返回 HTTP 201，无需外置 etcd 即可保证强一致。" : "Every write commits only after ≥2/3 voter acknowledgements, delivering strong consistency with zero external etcd.",
        out: zh
          ? "$ k3s server --cluster-init --node s1 --bind-address 10.0.0.1\n✓ 3 节点 Raft 多数派在线（s1 Leader · s2/s3 Follower）\n✓ 写入 ConfigMap quorum-test → 2/3 节点确认后返回 HTTP 201\n✓ 同步写入 SQLite WAL 与 Watch Outbox（0 丢写）"
          : "$ k3s server --cluster-init --node s1 --bind-address 10.0.0.1\n✓ 3-node Raft quorum online (s1 Leader · s2/s3 Follower)\n✓ ConfigMap write committed by 2/3 voters (HTTP 201)\n✓ Synced to SQLite WAL & Watch outbox (0 write loss)"
      },
      kill: {
        node: "s2", pill: zh ? "10/10 强杀 ≤4.76 s 切主" : "10/10 Failover ≤4.76 s", pillCls: "k-diag-pill--ok",
        detail: zh ? "连续 10 轮对当前 Leader 执行 kill -9 强杀，存活节点通过 PreVote 在 4.22–4.76 s 内选出新主并继续服务，250 次确认写零丢失。" : "Across 10 consecutive SIGKILL rounds on the active Leader, survivors elect a new Leader in 4.22–4.76 s with 0/250 lost writes.",
        out: zh
          ? "$ kill -9 $(pgrep -f 'k3s server --node s1')\n✓ s2 发起 PreVote → 获得 s2+s3 (2/3) 选票当选新 Leader (4.22–4.76 s)\n✓ 强杀前 25/25 已确认写入全部保留，切主后首批 10 写 100% 成功"
          : "$ kill -9 $(pgrep -f 'k3s server --node s1')\n✓ s2 wins PreVote with 2/3 voters (4.22–4.76 s)\n✓ 25/25 pre-kill writes intact; post-failover quorum writes pass 100%"
      },
      minority: {
        node: "s3", pill: zh ? "少数派 Fail-Closed (503)" : "Minority Fail-Closed (503)", pillCls: "k-diag-pill--err",
        detail: zh ? "发生网络分区时，孤立的 1/3 少数派节点无法凑齐多数派票数，所有写入立即返回 HTTP 503，彻底阻断脑裂双写。" : "During a network partition, an isolated 1/3 minority immediately rejects writes with HTTP 503 to prevent split-brain.",
        out: zh
          ? "$ kubectl --server=https://10.0.0.3:6443 create cm split-test\n✗ HTTP 503 Service Unavailable: raft quorum lost (1/3 voters reachable)\n✓ 少数派严格 Fail-Closed 拒写，绝不产生分叉历史"
          : "$ kubectl --server=https://10.0.0.3:6443 create cm split-test\n✗ HTTP 503 Service Unavailable: raft quorum lost (1/3 voters)\n✓ Minority fails closed — zero split-brain divergence"
      },
      rejoin: {
        node: "dr", pill: zh ? "旧主 1.80 s 追平 · DR 217 ms" : "Rejoin ≤1.80 s · DR 217 ms", pillCls: "k-diag-pill--ok",
        detail: zh ? "旧主重启重入后自动降级 Follower 并在 1.44–1.80 s 追平日志；极端全站损毁时用纯 K gzip 快照 217 ms 全站恢复（RPO = 0）。" : "A restarted old leader steps down and catches up in 1.44–1.80 s; total site loss recovers in 217 ms from Pure-K gzip snapshots (RPO = 0).",
        out: zh
          ? "$ k3s server --cluster-reset-restore-path snap.db.gz --data-dir /var/lib/k3s-dr\n✓ 旧主重入自动降级 Follower · 1.44–1.80 s 追平 25/25 写入\n✓ 全站清盘 gzip 快照恢复耗时 0.217 s · RPO = 0 丢失"
          : "$ k3s server --cluster-reset-restore-path snap.db.gz --data-dir /var/lib/k3s-dr\n✓ Old leader steps down & catches up 25/25 writes in 1.44–1.80 s\n✓ Full-site gzip DR restore completed in 0.217 s (RPO = 0)"
      }
    };
    function renderRaft(k) {
      var a = RAFT_ACTIONS[k];
      if (!a) return;
      document.querySelectorAll("[data-raft-act]").forEach(function (b) { b.setAttribute("aria-pressed", b.getAttribute("data-raft-act") === k ? "true" : "false"); });
      document.querySelectorAll("[data-raft-node]").forEach(function (n) { n.classList.toggle("is-selected", n.getAttribute("data-raft-node") === a.node); });
      var pill = document.getElementById("wb-raft-pill");
      var det = document.getElementById("wb-raft-detail");
      var out = document.getElementById("wb-raft-out");
      if (pill) { pill.textContent = a.pill; pill.className = "k-diag-pill " + a.pillCls; }
      if (det) det.textContent = a.detail;
      if (out) out.innerHTML = highlightCode(a.out);
    }
    document.querySelectorAll("[data-raft-act]").forEach(function (b) {
      b.addEventListener("click", function () { renderRaft(b.getAttribute("data-raft-act")); });
    });
    document.querySelectorAll("[data-raft-node]").forEach(function (n) {
      n.addEventListener("click", function () {
        var map = { s1: "quorum", s2: "kill", s3: "minority", dr: "rejoin" };
        renderRaft(map[n.getAttribute("data-raft-node")] || "quorum");
      });
    });

    // Tab 3: 4-Layer DDD Inspector
    var DDD_DATA = {
      interfaces: {
        title: zh ? "Interfaces · 协议接入与 Day-2 CLI" : "Interfaces · Wire API & Day-2 CLI", tag: "75 PROTOBUF · CEL",
        detail: zh ? "完整实现 Kubernetes JSON/Table/Protobuf 响应、Server-Side Apply、Watch Bookmarks、ValidatingAdmissionPolicy 与一体化运维 CLI。" : "Implements K8s JSON/Table/Protobuf wire formats, Server-Side Apply, Watch Bookmarks, VAP(CEL), and unified ops CLI.",
        log: "$ ls src/interfaces/\nk8s_router.k        # REST / Watch / SSA / StrategicMergePatch\nk8s_proto.k         # 75 Kubernetes Protobuf wire types\nenterprise_router.k # VAP (CEL) / CRD OpenAPI v3 pruning / CLI"
      },
      application: {
        title: zh ? "Application · CQRS 调谐与 Raft HA" : "Application · CQRS, Controllers & HA", tag: "462/462 CNCF",
        detail: zh ? "通过 KBoot CQRS 驱动核心 API、单快照 LEFT JOIN 控制器调谐循环、Kubelet 容器生命周期与 3 节点 Raft 强一致集群。" : "Drives K8s API CQRS handlers, single-snapshot SQLite WAL controllers, Kubelet lifecycle, and 3-node Raft HA.",
        log: "$ ls src/application/\napiserver_service.k  # ResourceVersion CAS (409) & Watch Outbox\ncontroller_service.k # Deployment / DaemonSet / Job / StatefulSet\nraft_cluster.k       # 3-Node Raft Election & Snapshot Sync\nkubelet_service.k    # Probes / Hooks / Start-Ownership"
      },
      domain: {
        title: zh ? "Domain · 零 I/O 形式化证明核" : "Domain · Zero-I/O Proved Kernel", tag: "0 I/O · 51 PROOFS",
        detail: zh ? "src/domain/ 严禁任何 HTTP/SQL/Socket 依赖，所有状态机不变量与 PodSecurity 策略均经 k verify 原生证明并由 make audit 强制守护。" : "src/domain/ bans all HTTP/SQL/Socket I/O; invariants and PodSecurity policies are proved directly via k verify and guarded by make audit.",
        log: "$ ls src/domain/\nworkload_ctx.k # PodSecurity Admission & Runtime Ownership\ncluster_ctx.k  # Node FSM, RBAC, Services & Policy Rules\nraft_ctx.k     # Overflow-Free Quorum & Join Stability Proofs"
      },
      infrastructure: {
        title: zh ? "Infrastructure · WAL / TLS 1.3 / krun" : "Infrastructure · WAL / TLS 1.3 / krun", tag: "ZERO GO · ZERO C",
        detail: zh ? "全部底层能力由锁定纯 K 依赖构成：SQLite WAL、k-crypto-tls（P-256 + Resumption）、外置 KEK 加密、krun CRI 与 DNS/Ingress。" : "Powered by pinned Pure-K packages: SQLite WAL, k-crypto-tls (P-256 + resumption), external KEK, krun CRI & built-in DNS/Ingress.",
        log: "$ ls src/infrastructure/\ntls_pki.k       # Pure-K TLS 1.3 + ECDSA P-256 + Rotation\nsecret_cipher.k # AEAD Secret Encryption + 0400 External KEK\ncri_runtime.k   # Embedded krun://2.2.0-k + knix Zero-HV\nnet_services.k  # UDP/TCP DNS, ClusterIP/NodePort & L7 Ingress"
      }
    };
    document.querySelectorAll("[data-ddd-id]").forEach(function (btn) {
      btn.addEventListener("click", function () {
        var d = DDD_DATA[btn.getAttribute("data-ddd-id")];
        if (!d) return;
        document.querySelectorAll("[data-ddd-id]").forEach(function (b) { b.classList.toggle("is-selected", b === btn); });
        var setT = function (id, txt) { var el = document.getElementById(id); if (el) el.textContent = txt; };
        setT("ddd-d-title", d.title);
        setT("ddd-d-tag", d.tag);
        setT("ddd-d-detail", d.detail);
        var logEl = document.getElementById("ddd-d-log");
        if (logEl) logEl.innerHTML = highlightCode(d.log);
      });
    });

    // Tab 4: Formal Verification & Security Guardrails
    var FV_DATA = {
      native: {
        file: "src/domain/raft_ctx.k", cmd: "$ k verify --solver builtin --no-cache src/domain/raft_ctx.k",
        pill: zh ? "51/51 原生证明 · 0 unknown" : "51/51 Native Proofs · 0 unknown",
        code: "// 无论集群规模多大，多数派判断绝不发生整数溢出：\nfn has_write_quorum(voters: i64, acks: i64) -> bool\n    ensures majority: result == (\n        voters > 0 && acks > 0 &&\n        acks <= voters && acks > voters - acks\n    )\n{\n    if voters <= 0 || acks <= 0 || acks > voters { return false; }\n    return voters - acks < acks;\n}",
        out: zh ? "✓ k verify --solver builtin --no-cache → 51/51 PROVED (0 unknown)\n✓ K-vs-TLC 状态一致性检验：5/5 模型 10/10 精确匹配" : "✓ k verify --solver builtin --no-cache → 51/51 PROVED (0 unknown)\n✓ K-vs-TLC exact state check: 5/5 models, 10/10 exact matches",
        note: zh ? "所有契约直接写在生产源码上并禁用缓存重新验证，绝不靠复制示例凑证明数。" : "Contracts live on production functions and are verified with --no-cache — never copied toy demos."
      },
      tla: {
        file: "specs/K3sRaftHA.tla + 35 specs", cmd: "$ make verify-tla",
        pill: zh ? "36 套 TLA+ 模型全绿" : "36 TLA+ Specs PASS",
        code: "// 覆盖 Raft 选举、心跳租约、控制面调谐、Watch 书签与容器所有权：\nInv_ElectionSafety ==\n    \\A a, b \\in Nodes : (role[a] = \"Leader\" /\\ role[b] = \"Leader\" /\\ term[a] = term[b]) => a = b\nInv_NoCommittedWriteLost ==\n    \\A w \\in AckedWrites : w \\in CommittedLog[CurrentLeader]",
        out: zh ? "✓ 36/36 套 TLA+ 规约全部通过 TLC 模型检验（0 死锁、0 反例）\n✓ 覆盖 K3sRaftHA / DeltaPreVote / PodStartOwnership / HostPortPublication" : "✓ 36/36 TLA+ specs passed TLC model checking (0 deadlocks, 0 counterexamples)\n✓ Covers K3sRaftHA, DeltaPreVote, PodStartOwnership & HostPortPublication",
        note: zh ? "并发交错、选主脑裂与网络分区由 TLA+/TLC 穷举探索，与函数级原生证明形成双保险。" : "Concurrent interleavings, elections, and partitions are exhaustively checked by TLC alongside native proofs."
      },
      z3: {
        file: "verification/z3_ownership + mutants", cmd: "$ make K=k check-start-recovery",
        pill: zh ? "Z3 + 11/11 变异体拦截" : "Z3 + 11/11 Mutants Caught",
        code: "// Pod 启动与清理所有权守卫（防止替换 Pod 误杀活跃沙箱）：\nfn can_bind_runtime(present: bool, same_uid: bool,\n                    has_cid: bool, same_cid: bool) -> bool\n    ensures result == (present && same_uid && (!has_cid || same_cid))\n{\n    if !present || !same_uid { return false; }\n    return !has_cid || same_cid;\n}",
        out: zh ? "✓ Z3 SMT 求解通过 · 11/11 注入变异体全部检出（0 逃逸）\n✓ Linux x86_64 GCC 实测行覆盖率 81.83% (32,862 / 40,161)" : "✓ Z3 SMT proved · 11/11 injected mutants caught (0 escapes)\n✓ Linux x86_64 GCC line coverage: 81.83% (32,862 / 40,161)",
        note: zh ? "通过主动注入 11 个所有权缺陷变异体，证明我们的形式化规约与回归测试真的能抓到真实 Bug。" : "11 planted ownership mutants confirm the formal specs and regression suite genuinely catch real defects."
      },
      boundary: {
        file: "CRI-AUDIT.zh-CN.md", cmd: "$ k3s check-config --data-dir /var/lib/k3s-k",
        pill: zh ? "零虚拟化诚实安全边界" : "Honest Zero-HV Boundary",
        code: "// 专一支持嵌入式 krun + knix，拒绝宿主机特权逃逸：\nif posture.privileged && ns_level != \"privileged\" {\n    return spec_fail(\"knix rejects privileged containers\");\n}\nif posture.host_network && ns_level != \"privileged\" {\n    return spec_fail(\"hostNetwork forbidden in sandbox\");\n}",
        out: zh ? "✓ Linux x86_64 企业 GA 就绪（72h 持久长稳运行中，ARM64 实机独立追踪）\n✓ 明确拒绝 privileged:true 与宿主机 iptables/eBPF CNI" : "✓ Linux x86_64 Enterprise GA ready (72h soak live; native ARM64 tracked separately)\n✓ Explicitly rejects privileged:true & host iptables/eBPF CNI",
        note: zh ? "坚持诚实边界声明：不隐藏不支持的特权场景，通过预检 Fail-Closed 保护集群与宿主机安全。" : "Transparent scope boundaries: unsupported privileged escapes fail closed at preflight instead of silently degrading."
      }
    };
    document.querySelectorAll("[data-fv-spec]").forEach(function (btn) {
      btn.addEventListener("click", function () {
        var d = FV_DATA[btn.getAttribute("data-fv-spec")];
        if (!d) return;
        document.querySelectorAll("[data-fv-spec]").forEach(function (b) { b.setAttribute("aria-pressed", b === btn ? "true" : "false"); });
        var setT = function (id, txt) { var el = document.getElementById(id); if (el) el.textContent = txt; };
        setT("wb-fv-file", d.file);
        setT("wb-fv-cmd", d.cmd);
        setT("wb-fv-pill", d.pill);
        setT("wb-fv-out", d.out);
        setT("wb-fv-note", d.note);
        var codeEl = document.getElementById("wb-fv-code");
        if (codeEl) codeEl.innerHTML = highlightCode(d.code);
      });
    });

    ["wb-raft-out", "ddd-d-log", "wb-fv-code"].forEach(function (id) {
      var el = document.getElementById(id);
      if (el) el.innerHTML = highlightCode(el.textContent || "");
    });
  }

  // ---------- 02: Pure-K K3s vs Go K3s Benchmark Explorer (1:1 with KAct) ----------
  function initBenchExplorer() {
    var container = document.getElementById("k-bench-rows");
    if (!container) return;
    var metricBtns = document.querySelectorAll("[data-bench-metric]");

    var GROUPS = {
      efficiency: {
        max: 30.0,
        rows: [
          { name: "AMD EPYC 250 QPS 混合内存效率", subZh: "5 轮实测 27.29×–28.35×（13.6 vs 0.49 QPS/MiB）", subEn: "5-round mixed mem efficiency 27.29×–28.35× vs Go K3s", val: 27.82, label: "27.8× 内存" },
          { name: "Intel Xeon 250 QPS 混合内存效率", subZh: "纯 K 18.73 MiB PSS (P99 0.627 ms) vs Go 509.13 MiB", subEn: "Pure-K 18.73 MiB PSS (0.627 ms P99) vs Go 509.13 MiB", val: 27.18, label: "27.2× 内存" },
          { name: "AMD EPYC 250 QPS 纯读内存效率", subZh: "5 轮实测 25.67×–26.53× · P99 0.55–0.64 ms", subEn: "5-round read mem efficiency 25.67×–26.53×", val: 26.10, label: "26.1× 内存" },
          { name: "AMD EPYC 250 QPS 纯读 CPU 效率", subZh: "5 轮实测 15.48×–17.50× req/CPU-s", subEn: "5-round read CPU efficiency 15.48×–17.50×", val: 16.49, label: "16.5× CPU" },
          { name: "Intel Xeon 250 QPS 混合 CPU 效率", subZh: "纯 K 1.66 s CPU (写 P99 1.92 ms) vs Go 25.57 s", subEn: "Pure-K 1.66 s CPU (1.92 ms write P99) vs Go 25.57 s", val: 15.42, label: "15.4× CPU" }
        ]
      },
      readtail: {
        max: 56.0,
        rows: [
          { name: "EPYC 32C · process-32 高并发读", subZh: "52,481 QPS / P99 0.991 ms vs Go 986 QPS / 54.77 ms", subEn: "52,481 QPS / 0.991 ms P99 vs Go 986 QPS / 54.77 ms", val: 53.23, label: "53.2× (52.5k)" },
          { name: "EPYC 32C · process-8 并发读", subZh: "28,542 QPS / P99 0.411 ms vs Go 1,435 QPS / 7.57 ms", subEn: "28,542 QPS / 0.411 ms P99 vs Go 1,435 QPS / 7.57 ms", val: 19.89, label: "19.9× (28.5k)" },
          { name: "Xeon 8C · process-32 高并发读", subZh: "27,491 QPS / P99 2.486 ms vs Go 1,795 QPS / 44.16 ms", subEn: "27,491 QPS / 2.486 ms P99 vs Go 1,795 QPS / 44.16 ms", val: 15.32, label: "15.3× (27.5k)" },
          { name: "Xeon 8C · process-8 并发读", subZh: "22,528 QPS / P99 0.629 ms vs Go 1,695 QPS / 8.52 ms", subEn: "22,528 QPS / 0.629 ms P99 vs Go 1,695 QPS / 8.52 ms", val: 13.29, label: "13.3× (22.5k)" },
          { name: "Xeon 8C · 单连接 Keep-Alive", subZh: "8,091 QPS / P50 0.12 ms vs Go 717 QPS / 1.36 ms", subEn: "8,091 QPS / 0.12 ms P50 vs Go 717 QPS / 1.36 ms", val: 11.29, label: "11.3× (8.1k)" }
        ]
      },
      tls: {
        max: 32.0,
        rows: [
          { name: "EPYC 32C · 空闲内存 (PSS)", subZh: "纯 K 12.63 MiB PSS vs Go 371.01 MiB PSS", subEn: "Pure-K 12.63 MiB PSS vs Go 371.01 MiB PSS", val: 29.38, label: "29.4× (12.6M)" },
          { name: "Xeon 8C · 空闲内存 (PSS)", subZh: "纯 K 12.09 MiB PSS vs Go 349.91 MiB PSS", subEn: "Pure-K 12.09 MiB PSS vs Go 349.91 MiB PSS", val: 28.94, label: "28.9× (12.1M)" },
          { name: "EPYC 32C · 冷启动至 HTTPS 就绪", subZh: "135.7 ms vs Go 2,711.5 ms", subEn: "135.7 ms vs Go 2,711.5 ms", val: 19.98, label: "20.0× (136ms)" },
          { name: "Xeon 8C · 冷启动至 HTTPS 就绪", subZh: "104.9 ms vs Go 2,038.7 ms", subEn: "104.9 ms vs Go 2,038.7 ms", val: 19.43, label: "19.4× (105ms)" },
          { name: "Xeon 8C · 纯 K TLS 1.3 完整握手", subZh: "467.4 QPS (P99 2.50 ms) vs Go 163.9 QPS (P99 100.1 ms)", subEn: "467.4 QPS (2.50 ms P99) vs Go 163.9 QPS (100.1 ms P99)", val: 10.50, label: "2.85× / 40×P99" }
        ]
      },
      ha: {
        max: 100.0,
        rows: [
          { name: "10/10 强杀 Leader 选主与零丢写", subZh: "3 节点 Raft 10 轮强杀选主 4.22–4.76 s · 0/250 丢写", subEn: "10/10 SIGKILL failovers in 4.22–4.76 s · 0/250 loss", val: 96, label: "≤4.76 s · 0 丢" },
          { name: "全站清盘 gzip 快照恢复 (DR)", subZh: "在线压缩快照 -> 删库 -> 全新目录恢复验证 · RPO = 0", subEn: "Online gzip snapshot -> wipe -> fresh-dir restore · RPO = 0", val: 98, label: "217 ms · RPO=0" },
          { name: "旧主重入自动追平 (10/10)", subZh: "降级 Follower 并在 1.44–1.80 s 内追平 25/25 写入", subEn: "Steps down & catches up 25/25 writes in 1.44–1.80 s", val: 92, label: "≤1.80 s 追平" },
          { name: "100 并发真实 krun+knix Pod", subZh: "3 轮中位 5.74 s 全部就绪 · 1.19 MiB/Pod · 0 FD 泄漏", subEn: "3-round median 5.74 s ready · 1.19 MiB/Pod · 0 FD leaks", val: 88, label: "5.74 s · 1.19M" }
        ]
      }
    };

    var curMetric = "efficiency";
    function renderRows(metric) {
      curMetric = GROUPS[metric] ? metric : "efficiency";
      var zh = isZh();
      var g = GROUPS[curMetric];
      container.innerHTML = g.rows.map(function (w) {
        var pct = Math.max(12, Math.min(100, (w.val / g.max) * 100));
        return (
          '<div class="k-bench-row">' +
            '<div class="k-bench-name">' + w.name + '<small>' + (zh ? w.subZh : w.subEn) + '</small></div>' +
            '<div class="k-bench-track">' +
              '<div class="k-bench-fill" style="width:' + pct.toFixed(1) + '%"></div>' +
            '</div>' +
            '<div class="k-bench-val">' + w.label + '</div>' +
          '</div>'
        );
      }).join("");
    }

    metricBtns.forEach(function (btn) {
      btn.addEventListener("click", function () {
        var m = btn.getAttribute("data-bench-metric");
        metricBtns.forEach(function (b) { b.setAttribute("aria-pressed", b === btn ? "true" : "false"); });
        syncPillBar(btn.closest("[data-k-pill-bar]"), true);
        renderRows(m);
      });
    });

    renderRows("efficiency");
    window.__kRefreshBenchLocale = function () { renderRows(curMetric); };
  }

  window.__kRefreshLocaleViews = function () {
    if (window.__kRefreshStudioLocale) window.__kRefreshStudioLocale();
    if (window.__kRefreshBenchLocale) window.__kRefreshBenchLocale();
  };

  // ---------- 04: Architecture Atlas & Lightbox ----------
  function openLightbox(src, title, svgUrl) {
    var modal = document.getElementById("k-lightbox");
    var img = document.getElementById("k-lightbox-img");
    var ttl = document.getElementById("k-lightbox-title");
    var openLink = document.getElementById("k-lightbox-open");
    if (!modal || !img) return;
    var themedSrc = themedDiagramUrl(src);
    var themedHref = svgUrl ? themedDiagramUrl(svgUrl) : "";
    img.src = themedSrc;
    img.alt = title || "Diagram";
    if (ttl) ttl.textContent = title || (isZh() ? "kfik 架构图解" : "kfik Architecture Diagram");
    if (openLink) {
      if (themedHref) {
        openLink.href = themedHref;
        openLink.style.display = "";
      } else {
        openLink.style.display = "none";
      }
    }
    modal.classList.add("open");
  }

  function initAtlasAndLightbox() {
    var modal = document.getElementById("k-lightbox");
    var closeBtn = document.getElementById("k-lightbox-close");
    if (modal) {
      var close = function () { modal.classList.remove("open"); };
      if (closeBtn) closeBtn.addEventListener("click", close);
      modal.addEventListener("click", function (e) { if (e.target === modal) close(); });
      document.addEventListener("keydown", function (e) { if (e.key === "Escape") close(); });
    }

    var atlasTabs = document.querySelectorAll("[data-atlas-tab]");
    var atlasImg = document.getElementById("k-atlas-img");
    var atlasCap = document.getElementById("k-atlas-caption");
    var atlasSvg = document.getElementById("k-atlas-svg-link");
    var atlasZoom = document.getElementById("k-atlas-zoom");

    if (atlasTabs.length && atlasImg) {
      atlasTabs.forEach(function (tab) {
        tab.addEventListener("click", function () {
          atlasTabs.forEach(function (t) { t.setAttribute("aria-pressed", t === tab ? "true" : "false"); });
          syncPillBar(tab.closest("[data-k-pill-bar]"), true);
          var src = tab.getAttribute("data-src");
          if (src) {
            var themed = themedDiagramUrl(src);
            atlasImg.src = themed;
            atlasImg.alt = tab.textContent;
            if (atlasSvg) atlasSvg.href = themed;
          }
          if (atlasCap) atlasCap.textContent = tab.getAttribute("data-caption") || "";
        });
      });
      var zoomAtlas = function () {
        var curSrc = atlasImg.getAttribute("src") || atlasImg.src;
        var curHref = atlasSvg ? (atlasSvg.getAttribute("href") || atlasSvg.href) : curSrc;
        openLightbox(curSrc, atlasImg.alt, curHref);
      };
      atlasImg.addEventListener("click", zoomAtlas);
      if (atlasZoom) atlasZoom.addEventListener("click", zoomAtlas);
    }

    var activeLang = getActiveLang();
    document.querySelectorAll('.doc-body img[src*="diagrams/"]').forEach(function (img) {
      var parentLink = img.closest("a");
      var container = img.closest("p");
      if (container && !container.querySelector(".diagram-frame-bar")) {
        var bar = document.createElement("div");
        bar.className = "diagram-frame-bar";
        var desc = document.createElement("span");
        desc.setAttribute("data-en", "kfik Architecture Diagram");
        desc.setAttribute("data-zh", "kfik 架构图解");
        desc.textContent = activeLang === "zh" ? "kfik 架构图解" : "kfik Architecture Diagram";
        var acts = document.createElement("span");
        acts.className = "diagram-frame-actions";
        var zoomBtn = document.createElement("button");
        zoomBtn.type = "button";
        zoomBtn.className = "stage-chip";
        zoomBtn.setAttribute("data-en", "Inspect");
        zoomBtn.setAttribute("data-zh", "放大查看");
        zoomBtn.textContent = activeLang === "zh" ? "放大查看" : "Inspect";
        zoomBtn.addEventListener("click", function () {
          var liveHref = parentLink ? parentLink.getAttribute("href") : img.getAttribute("src");
          openLightbox(liveHref || img.src, img.alt || "kfik Architecture Diagram", liveHref);
        });
        acts.appendChild(zoomBtn);
        bar.appendChild(desc);
        bar.appendChild(acts);
        container.appendChild(bar);
      }
    });
    syncThemeDiagrams();
  }

  // ---------- KUI Companion Guide Bot (#k-guide) — Spring-Damper + Card-Rim Perches ----------
  function initGuideBot() {
    var guide = document.getElementById("k-guide");
    var shell = document.getElementById("k-guide-shell") || (guide && guide.querySelector(".k-guide-shell"));
    var trigger = document.getElementById("k-guide-trigger");
    var choices = document.getElementById("k-guide-choices");
    var speech = document.getElementById("k-guide-speech");
    var speechTitle = document.getElementById("k-speech-title");
    var trailCanvas = document.getElementById("k-guide-trail");
    if (!guide || !shell || !trigger || !choices || !speech || !speechTitle) return;

    var REST_W = 56;
    var REST_H = 36;
    var MENU_W = 292;
    var MENU_H = 256;
    var TRAIL_WINDOW_MS = 220;

    var isLanding = document.documentElement.getAttribute("data-layout") === "landing";
    var topbar = document.querySelector("header.topbar");
    var docks = Array.prototype.slice.call(document.querySelectorAll("[data-k-dock]"));
    var cmdDock = document.querySelector('[data-k-dock="cmd"]');
    var trailCtx = trailCanvas && trailCanvas.getContext ? trailCanvas.getContext("2d") : null;
    var reducedMedia = window.matchMedia
      ? window.matchMedia("(prefers-reduced-motion: reduce)")
      : { matches: false };

    var mode = "scroll"; // "scroll" | "pointer" | "menu"
    var hoverTarget = null;
    var leaveAt = 0;
    var feedbackUntil = 0;
    var pointer = null;

    var pos = { x: 0, y: 0 };
    var vel = { x: 0, y: 0 };
    var goal = { x: 0, y: 0 };
    var stretch = 0;
    var shear = 0;
    var trip = null;
    var hopStart = 0;
    var hopDur = 0;
    var hopAmp = 0;
    var cushion = 0;
    var cushionVel = 0;
    var wasFlying = false;
    var placedOnce = false;
    var dirty = true;
    var lastMs = 0;
    var rafId = 0;
    var trailNodes = [];
    var trailDirty = false;

    function nowMs() {
      return window.performance ? performance.now() : Date.now();
    }

    function smooth5(u) {
      var c = clamp01(u);
      return c * c * c * (10 + c * (-15 + 6 * c));
    }

    function tripDuration(span) {
      return Math.max(0.12, Math.min(0.46, 0.08 + 0.016 * Math.sqrt(Math.abs(span))));
    }

    function dist(a, b) {
      return Math.hypot(a.x - b.x, a.y - b.y);
    }

    function headerBottom() {
      if (!topbar) return 56;
      return Math.max(48, topbar.getBoundingClientRect().bottom);
    }

    function escapeHtml(ch) {
      if (ch === "&") return "&amp;";
      if (ch === "<") return "&lt;";
      if (ch === ">") return "&gt;";
      if (ch === '"') return "&quot;";
      return ch;
    }

    function setTitleAnimated(text) {
      if (reducedMedia.matches || document.hidden) {
        speechTitle.textContent = text;
        return;
      }
      var chars = Array.from(text);
      var out = "";
      for (var i = 0; i < chars.length; i++) {
        var delay = Math.min(220, i * 10);
        out += '<span class="speech-char" style="--char-delay:' + delay + 'ms">' + escapeHtml(chars[i]) + "</span>";
      }
      speechTitle.innerHTML = out;
    }

    function resetShellSize() {
      if (mode !== "menu") {
        shell.style.setProperty("--shell-w", REST_W + "px");
        shell.style.setProperty("--shell-h", REST_H + "px");
      } else {
        shell.style.removeProperty("--shell-w");
        shell.style.removeProperty("--shell-h");
      }
    }

    function syncSpeechBox() {
      if (!speech.hidden) {
        var w = Math.max(152, speech.offsetWidth);
        var h = Math.max(38, speech.offsetHeight);
        shell.style.setProperty("--shell-w", w.toFixed(1) + "px");
        shell.style.setProperty("--shell-h", h.toFixed(1) + "px");
      }
    }

    function clearSpeech() {
      feedbackUntil = 0;
      speech.hidden = true;
      guide.removeAttribute("data-hint");
      guide.removeAttribute("data-below");
      resetShellSize();
    }

    function showHint(text, autoHideMs) {
      if (mode === "menu" || !text) return;
      setTitleAnimated(text);
      speech.hidden = false;
      guide.setAttribute("data-hint", "");
      syncSpeechBox();
      if (autoHideMs && autoHideMs > 0) {
        feedbackUntil = nowMs() + autoHideMs;
        cushionVel = 2.4;
      } else {
        feedbackUntil = 0;
      }
      dirty = true;
      kick();
    }

    window.__kShowGuideHint = showHint;

    function setOpen(open) {
      leaveAt = 0;
      hoverTarget = null;
      feedbackUntil = 0;
      speech.hidden = true;
      guide.removeAttribute("data-hint");
      choices.hidden = !open;
      mode = open ? "menu" : "scroll";
      if (open) guide.setAttribute("data-open", "");
      else guide.removeAttribute("data-open");
      resetShellSize();
      trigger.setAttribute("aria-expanded", open ? "true" : "false");
      var lbl = trigger.getAttribute(open ? "data-close-label" : "data-open-label");
      if (lbl) trigger.setAttribute("aria-label", lbl);
      if (!open) cushionVel = -1.8;
      dirty = true;
      kick();
    }

    function rimPoint(el) {
      var r = el.getBoundingClientRect();
      return {
        x: r.right - Math.min(42, Math.max(28, r.width * 0.06)),
        y: r.top - 8
      };
    }

    function computeDestination() {
      var vw = window.innerWidth || 1280;
      var vh = window.innerHeight || 800;
      var topBarB = headerBottom();
      var topSafe = topBarB + 12;
      var p = null;

      if (mode === "menu") {
        p = { x: pos.x || (vw - 46), y: pos.y || (vh - 28) };
      } else if (hoverTarget && hoverTarget.isConnected) {
        var hr = hoverTarget.getBoundingClientRect();
        if (hr.width > 0 && hr.height > 0 && hr.bottom > topBarB && hr.top < vh) {
          p = { x: hr.left + hr.width * 0.5, y: hr.top - 10 };
        }
      }

      if (!p) {
        if (!isLanding) {
          p = { x: vw - 44, y: vh - 24 };
        } else {
          var scrollY = window.scrollY || 0;
          var homePt = cmdDock ? rimPoint(cmdDock) : { x: vw - 44, y: vh * 0.62 };
          if (scrollY < 48 && cmdDock) {
            p = homePt;
          } else {
            // KUI-faithful outer-right studio margin glide beside the active section card,
            // so the bot never collides with section toolbars ([打开 SVG] / [全屏放大] / status pills).
            var bestDock = null;
            var bestScore = Infinity;
            var viewportFocusY = vh * 0.48;
            for (var i = 0; i < docks.length; i++) {
              var d = docks[i];
              if (d === cmdDock) continue;
              var dr = d.getBoundingClientRect();
              if (dr.width <= 0 || dr.height <= 0) continue;
              var mid = dr.top + Math.min(dr.height * 0.45, 220);
              var score = Math.abs(mid - viewportFocusY);
              if (score < bestScore) {
                bestScore = score;
                bestDock = dr;
              }
            }

            if (bestDock && vw - bestDock.right >= 64) {
              var targetX = Math.min(vw - 38, bestDock.right + 38);
              var rawY = bestDock.top + Math.min(bestDock.height * 0.36, 180);
              var targetY = Math.max(topBarB + 64, Math.min(vh - 36, rawY));
              if (scrollY < 180) {
                var blend = smooth5((scrollY - 48) / 132);
                p = {
                  x: homePt.x + (targetX - homePt.x) * blend,
                  y: homePt.y + (targetY - homePt.y) * blend
                };
              } else {
                p = { x: targetX, y: targetY };
              }
            } else {
              p = { x: vw - 42, y: vh - 24 };
            }
          }
        }
      }

      var isMenu = mode === "menu";
      var hasSpeech = !speech.hidden;
      var w = isMenu ? Math.min(MENU_W, vw - 28) : (hasSpeech ? Math.max(152, speech.offsetWidth) : REST_W);
      var h = isMenu ? MENU_H : (hasSpeech ? Math.max(38, speech.offsetHeight) : REST_H);

      var below = (isMenu || hasSpeech) && (p.y - h < topSafe);
      if (below) guide.setAttribute("data-below", "");
      else guide.removeAttribute("data-below");

      var clampedY;
      if (below && hasSpeech && hoverTarget) {
        var tr = hoverTarget.getBoundingClientRect();
        clampedY = Math.max(topSafe + REST_H, Math.min(vh - h - 12, tr.bottom + REST_H + 10));
      } else if (below) {
        clampedY = Math.max(topSafe + REST_H, Math.min(vh - h + REST_H - 12, p.y));
      } else {
        clampedY = Math.max(topSafe + h, Math.min(vh - 16, p.y));
      }

      var clampedX = Math.max(w * 0.5 + 14, Math.min(vw - w * 0.5 - 14, p.x));
      return { x: clampedX, y: clampedY };
    }

    function aimFlight(to, now) {
      if (!placedOnce) {
        pos.x = to.x;
        pos.y = to.y;
        goal.x = to.x;
        goal.y = to.y;
        return;
      }
      var jump = dist(pos, to);
      if (mode === "pointer" && !reducedMedia.matches && dist(goal, to) > 0.5) {
        var dx = to.x - pos.x;
        var dy = to.y - pos.y;
        var ty = tripDuration(dy);
        var delay = (Math.abs(vel.x) < 40 && Math.abs(vel.y) < 40 && Math.abs(dy) > 44 && Math.abs(dx) > 26)
          ? ty * 0.72
          : 0;
        trip = {
          start: now,
          fromX: pos.x,
          fromY: pos.y,
          velX: vel.x,
          velY: vel.y,
          delay: delay,
          tx: tripDuration(dx),
          ty: ty
        };
        if (jump > 28) {
          hopStart = now;
          hopDur = Math.max(190, Math.min(440, (0.17 + Math.sqrt(jump) * 0.013) * 1000));
          hopAmp = Math.max(8, Math.min(30, jump * 0.13));
        }
      }
      goal.x = to.x;
      goal.y = to.y;
    }

    function stepFlight(now, dt, reduced) {
      if (reduced || mode === "menu") {
        pos.x = goal.x;
        pos.y = goal.y;
        vel.x = 0;
        vel.y = 0;
        trip = null;
        stretch = 0;
        shear = 0;
        return true;
      }

      if (mode === "scroll" || !trip) {
        var k = 20;
        var decay = Math.exp(-k * dt);
        var dx = pos.x - goal.x;
        var sx = vel.x + k * dx;
        pos.x = goal.x + (dx + sx * dt) * decay;
        vel.x = (vel.x - k * sx * dt) * decay;

        var dy = pos.y - goal.y;
        var sy = vel.y + k * dy;
        pos.y = goal.y + (dy + sy * dt) * decay;
        vel.y = (vel.y - k * sy * dt) * decay;
        trip = null;
      } else {
        var t = (now - trip.start) / 1000;
        var stepAxis = function (from, to, speed, elapsed, secs) {
          var u = clamp01(elapsed / secs);
          var r = 1 - u;
          return [
            from + (to - from) * smooth5(u) + speed * secs * u * r * r * r,
            (to - from) * 30 * u * u * r * r / secs + speed * r * r * (1 - 4 * u)
          ];
        };
        var rx = stepAxis(trip.fromX, goal.x, trip.velX, t - trip.delay, trip.tx);
        var ry = stepAxis(trip.fromY, goal.y, trip.velY, t, trip.ty);
        pos.x = rx[0];
        vel.x = rx[1];
        pos.y = ry[0];
        vel.y = ry[1];
        if (t >= Math.max(trip.tx + trip.delay, trip.ty)) {
          trip = null;
        }
      }

      var speed = Math.hypot(vel.x, vel.y);
      var resting = !trip && dist(pos, goal) < 0.35 && speed < 5;
      if (resting) {
        pos.x = goal.x;
        pos.y = goal.y;
        vel.x = 0;
        vel.y = 0;
      }

      var power = Math.min(0.12, speed / 10500);
      var norm = Math.max(1, speed * speed);
      var blend = 1 - Math.exp(-dt * 24);
      stretch += (power * (vel.x * vel.x - vel.y * vel.y) / norm - stretch) * blend;
      shear += (power * 2 * vel.x * vel.y / norm - shear) * blend;
      return resting;
    }

    function stepTrail(now, x, y, flying, reduced) {
      if (!trailCanvas || !trailCtx) return false;
      var introPlaying = document.body.hasAttribute("data-k-intro-active");
      if (reduced || introPlaying || guide.hasAttribute("data-concealed")) {
        trailNodes.length = 0;
        if (trailDirty) {
          trailCtx.setTransform(1, 0, 0, 1, 0, 0);
          trailCtx.clearRect(0, 0, trailCanvas.width, trailCanvas.height);
          trailDirty = false;
        }
        return false;
      }

      var cy = y - REST_H * 0.5;
      if (flying) {
        var last = trailNodes.length ? trailNodes[trailNodes.length - 1] : null;
        if (!last || Math.hypot(last.x - x, last.y - cy) > 2.2) {
          if (trailNodes.length >= 26) trailNodes.shift();
          trailNodes.push({ x: x, y: cy, at: now });
        }
      }

      while (trailNodes.length && now - trailNodes[0].at > TRAIL_WINDOW_MS) {
        trailNodes.shift();
      }

      if (trailNodes.length < 2) {
        if (trailDirty) {
          trailCtx.setTransform(1, 0, 0, 1, 0, 0);
          trailCtx.clearRect(0, 0, trailCanvas.width, trailCanvas.height);
          trailDirty = false;
        }
        return trailNodes.length > 0;
      }

      var vw = window.innerWidth || 1280;
      var vh = window.innerHeight || 800;
      var dpr = Math.max(1, Math.min(2, window.devicePixelRatio || 1));
      var pw = Math.max(1, Math.round(vw * dpr));
      var ph = Math.max(1, Math.round(vh * dpr));
      if (trailCanvas.width !== pw || trailCanvas.height !== ph) {
        trailCanvas.width = pw;
        trailCanvas.height = ph;
      }
      trailCtx.setTransform(dpr, 0, 0, dpr, 0, 0);
      trailCtx.clearRect(0, 0, vw, vh);

      var n = trailNodes.length;
      var tail = trailNodes[0];
      var head = trailNodes[n - 1];
      if (Math.hypot(head.x - tail.x, head.y - tail.y) < 3) return true;

      var left = [];
      var right = [];
      for (var i = 0; i < n; i++) {
        var cur = trailNodes[i];
        var prev = trailNodes[Math.max(0, i - 1)];
        var next = trailNodes[Math.min(n - 1, i + 1)];
        var tx = next.x - prev.x;
        var ty = next.y - prev.y;
        var len = Math.max(0.001, Math.hypot(tx, ty));
        var nx = -ty / len;
        var ny = tx / len;
        var age01 = clamp01((now - cur.at) / TRAIL_WINDOW_MS);
        var prog = i / (n - 1);
        var halfW = 9.5 * Math.pow(prog, 1.35) * (1 - age01);
        left.push([cur.x + nx * halfW, cur.y + ny * halfW]);
        right.push([cur.x - nx * halfW, cur.y - ny * halfW]);
      }

      var dark = document.documentElement.getAttribute("data-theme") === "dark";
      var headAge = clamp01((now - head.at) / TRAIL_WINDOW_MS);
      var maxAlpha = Math.pow(1 - headAge, 2) * (dark ? 0.30 : 0.16);
      if (maxAlpha > 0.004) {
        var grad = trailCtx.createLinearGradient(tail.x, tail.y, head.x, head.y);
        var rgb = dark ? "255, 255, 255" : "23, 23, 23";
        grad.addColorStop(0, "rgba(" + rgb + ", 0)");
        grad.addColorStop(0.45, "rgba(" + rgb + ", " + (maxAlpha * 0.35).toFixed(3) + ")");
        grad.addColorStop(1, "rgba(" + rgb + ", " + maxAlpha.toFixed(3) + ")");
        trailCtx.fillStyle = grad;
        trailCtx.beginPath();
        trailCtx.moveTo(tail.x, tail.y);
        for (var a = 1; a < left.length; a++) trailCtx.lineTo(left[a][0], left[a][1]);
        for (var b = right.length - 1; b >= 1; b--) trailCtx.lineTo(right[b][0], right[b][1]);
        trailCtx.closePath();
        trailCtx.fill();
        trailDirty = true;
      }
      return true;
    }

    function tick(now) {
      rafId = 0;
      if (!guide.isConnected) {
        lastMs = 0;
        return;
      }
      var hiddenDoc = !!document.hidden;
      var dt = lastMs === 0 ? 0.016 : Math.max(0.001, Math.min(0.05, (now - lastMs) / 1000));
      lastMs = now;

      if (leaveAt > 0 && now >= leaveAt) {
        leaveAt = 0;
        hoverTarget = null;
        if (mode === "pointer") mode = "scroll";
        if (feedbackUntil === 0) clearSpeech();
        dirty = true;
      }

      if (feedbackUntil > 0 && now >= feedbackUntil) {
        clearSpeech();
        dirty = true;
      }

      if (dirty) {
        var to = computeDestination();
        aimFlight(to, now);
        dirty = false;
      }

      var reduced = !!reducedMedia.matches || hiddenDoc;
      var rest = stepFlight(now, dt, reduced);
      var x = pos.x;
      var y = pos.y;

      var hopActive = false;
      if (!reduced && hopDur > 0 && now < hopStart + hopDur) {
        var u = clamp01((now - hopStart) / hopDur);
        var arc = 4 * u * (1 - u);
        y = Math.max(headerBottom() + REST_H + 10, y - hopAmp * arc);
        hopActive = true;
      }

      var flying = !reduced && mode !== "menu" && (hopActive || !rest || Math.abs(stretch) > 0.025);
      if (wasFlying && !flying && mode !== "menu") {
        cushionVel = -1.85;
      }
      wasFlying = flying;

      if (reduced) {
        cushion = 0;
        cushionVel = 0;
      } else {
        var acc = -440 * cushion - 26 * cushionVel;
        cushionVel += acc * dt;
        cushion = Math.max(-0.14, Math.min(0.14, cushion + cushionVel * dt));
        if (Math.abs(cushion) < 0.002 && Math.abs(cushionVel) < 0.02) {
          cushion = 0;
          cushionVel = 0;
        }
      }

      var ma = Math.max(0.76, 1 + stretch - cushion * 0.7);
      var mb = shear;
      var md = (1 + mb * mb) / ma;
      guide.style.setProperty("--flight-pose", "matrix(" + ma.toFixed(4) + "," + mb.toFixed(4) + "," + mb.toFixed(4) + "," + md.toFixed(4) + ",0,0)");
      guide.style.setProperty("--guide-x", x.toFixed(2) + "px");
      guide.style.setProperty("--guide-y", y.toFixed(2) + "px");

      if (pointer && mode !== "menu") {
        var gx = pointer.x - x;
        var gy = pointer.y - (y - 19);
        var gaze = Math.max(55, Math.hypot(gx, gy));
        guide.style.setProperty("--look-x", (gx * 3.8 / gaze).toFixed(2) + "px");
        guide.style.setProperty("--look-y", (gy * 2.8 / gaze).toFixed(2) + "px");
      }

      syncSpeechBox();
      if (!placedOnce) {
        placedOnce = true;
        guide.setAttribute("data-placed", "");
      }

      var trailActive = stepTrail(now, x, y, flying, reduced);
      var keep = dirty
        || !rest
        || hopActive
        || trailActive
        || (Math.abs(stretch) + Math.abs(shear) > 0.0008)
        || Math.abs(cushion) > 0.002
        || Math.abs(cushionVel) > 0.02
        || leaveAt > 0
        || feedbackUntil > 0;

      if (keep && !hiddenDoc) {
        rafId = requestAnimationFrame(tick);
      } else {
        lastMs = 0;
      }
    }

    function kick() {
      if (document.hidden) {
        tick(nowMs());
        return;
      }
      if (!rafId) {
        rafId = requestAnimationFrame(tick);
      }
    }

    trigger.addEventListener("click", function (e) {
      e.stopPropagation();
      setOpen(!guide.hasAttribute("data-open"));
    });

    choices.addEventListener("click", function (e) {
      if (e.target.closest("a")) setOpen(false);
    });

    document.addEventListener("click", function (e) {
      if (guide.hasAttribute("data-open") && !guide.contains(e.target)) {
        setOpen(false);
      }
    });

    document.addEventListener("keydown", function (e) {
      if (e.key === "Escape" && guide.hasAttribute("data-open")) {
        setOpen(false);
      }
    });

    document.querySelectorAll("[data-k-hint]").forEach(function (el) {
      if (el.closest("header.topbar")) return;
      el.addEventListener("pointerenter", function () {
        if (mode === "menu") return;
        leaveAt = 0;
        hoverTarget = el;
        mode = "pointer";
        var h = el.getAttribute("data-k-hint");
        if (h) showHint(h, 0);
        dirty = true;
        kick();
      });
      el.addEventListener("pointerleave", function () {
        if (mode === "menu") return;
        leaveAt = nowMs() + 140;
        kick();
      });
    });

    window.addEventListener("pointermove", function (e) {
      pointer = { x: e.clientX, y: e.clientY };
      if (!rafId && mode !== "menu") {
        var gx = pointer.x - pos.x;
        var gy = pointer.y - (pos.y - 19);
        var gaze = Math.max(55, Math.hypot(gx, gy));
        guide.style.setProperty("--look-x", (gx * 3.8 / gaze).toFixed(2) + "px");
        guide.style.setProperty("--look-y", (gy * 2.8 / gaze).toFixed(2) + "px");
      }
    }, { passive: true });

    window.addEventListener("scroll", function () {
      if (mode === "menu") return;
      if (hoverTarget) {
        hoverTarget = null;
        if (feedbackUntil === 0) clearSpeech();
      }
      mode = "scroll";
      dirty = true;
      kick();
    }, { passive: true });

    window.addEventListener("resize", function () {
      dirty = true;
      kick();
    }, { passive: true });

    document.addEventListener("visibilitychange", function () {
      if (!document.hidden) {
        dirty = true;
        kick();
      }
    });

    document.addEventListener("klang:intro-done", function () {
      dirty = true;
      kick();
    });

    resetShellSize();
    tick(nowMs());
  }

  // ---------- Code Blocks, Tables, Outline Spy & Full-Spec Hash Auto-Open ----------
  function detectLang(el) {
    var cls = (el.className || "").split(/\s+/);
    for (var i = 0; i < cls.length; i++) {
      var c = cls[i];
      if (c && c !== "sourceCode" && c !== "numberLines") {
        return c === "klang" ? "k" : c;
      }
    }
    var code = el.querySelector("code");
    if (code && code.className) {
      var m = code.className.match(/language-([a-zA-Z0-9_+-]+)/);
      if (m) return m[1] === "klang" ? "k" : m[1];
    }
    var raw = (el.textContent || "").trim();
    if (/^(\$ |curl |git |k (?:build|run|check|fmt|pkg|lsp)\b|cmake |ninja |python3? )/m.test(raw)) return "sh";
    if (/^(irm |powershell)/im.test(raw)) return "powershell";
    if (/^#include\b|\bint32_t\b|\bvoid\s+\w+\s*\(/m.test(raw)) return "c";
    if (/^\s*\{[\s\S]*"[^"]+"\s*:/.test(raw)) return "json";
    if (/\b(?:fn|async\s+fn|checkfree\s+fn|struct|enum|import|var|let|defer|errdefer|using)\b|\[>\.\.<?\]|\[:\]/.test(raw)) return "k";
    return "txt";
  }

  function enhanceCodeBlocks() {
    var body = document.querySelector(".doc-body");
    if (!body) return;
    var activeLang = getActiveLang();
    body.querySelectorAll("div.sourceCode, pre").forEach(function (block) {
      if (block.closest("[data-kb-scrolly], .kb-code-window, .kui-mermaid-wrap, .k-lab-fig")) return;
      if (block.classList.contains("mermaid")) return;
      if (block.tagName === "PRE" && block.parentElement && block.parentElement.classList.contains("sourceCode")) return;
      if (block.parentElement && block.parentElement.classList.contains("kui-code-wrap")) return;

      var lang = detectLang(block);
      var wrap = document.createElement("div");
      wrap.className = "kui-code-wrap";

      var head = document.createElement("div");
      head.className = "kui-code-head";

      var label = document.createElement("span");
      label.className = "kui-code-lang";
      label.textContent = lang;

      var btn = document.createElement("button");
      btn.type = "button";
      btn.className = "kui-copy-btn";
      btn.setAttribute("data-en", "Copy");
      btn.setAttribute("data-zh", "复制");
      btn.textContent = activeLang === "zh" ? "复制" : "Copy";
      btn.addEventListener("click", function () {
        copyText(block.innerText.replace(/\n$/, ""), btn);
      });

      head.appendChild(label);
      head.appendChild(btn);
      block.parentNode.insertBefore(wrap, block);
      wrap.appendChild(head);
      wrap.appendChild(block);
    });
  }

  function enhanceTables() {
    var isZh = (document.documentElement.lang || "").toLowerCase().indexOf("zh") === 0;
    var hintText = isZh ? "左右滚动查看完整表格 ↔" : "Scroll horizontally to view full table ↔";
    document.querySelectorAll(".doc-body table").forEach(function (tbl) {
      var wrap = tbl.parentElement;
      if (!wrap || !wrap.classList.contains("table-wrap")) {
        wrap = document.createElement("div");
        wrap.className = "table-wrap";
        tbl.parentNode.insertBefore(wrap, tbl);
        wrap.appendChild(tbl);
      }
      if (wrap.dataset.kTableEnhanced === "1") return;
      wrap.dataset.kTableEnhanced = "1";
      var box = wrap.parentElement;
      if (!box || !box.classList.contains("table-box")) {
        box = document.createElement("div");
        box.className = "table-box";
        wrap.parentNode.insertBefore(box, wrap);
        box.appendChild(wrap);
      }
      var hint = document.createElement("div");
      hint.className = "table-scroll-hint";
      hint.setAttribute("aria-hidden", "true");
      hint.textContent = hintText;
      hint.hidden = true;
      box.insertBefore(hint, wrap);
      function syncScroll() {
        var maxScroll = wrap.scrollWidth - wrap.clientWidth;
        var scrollable = maxScroll > 2;
        hint.hidden = !scrollable;
        wrap.classList.toggle("can-scroll-left", scrollable && wrap.scrollLeft > 2);
        wrap.classList.toggle("can-scroll-right", scrollable && wrap.scrollLeft < maxScroll - 2);
      }
      wrap.addEventListener("scroll", syncScroll, { passive: true });
      if (typeof ResizeObserver === "function") {
        var ro = new ResizeObserver(syncScroll);
        ro.observe(wrap);
        ro.observe(tbl);
      } else {
        window.addEventListener("resize", syncScroll, { passive: true });
      }
      syncScroll();
    });
  }

  function initFullSpecHash() {
    var spec = document.getElementById("k-full-spec");
    if (!spec) return;
    function checkHash() {
      var h = window.location.hash;
      if (!h || h.length <= 1) return;
      var id = decodeURIComponent(h.slice(1));
      var target = document.getElementById(id) || document.querySelector('a[name="' + CSS.escape(id) + '"]');
      if (target && spec.contains(target)) {
        spec.open = true;
        setTimeout(function () {
          target.scrollIntoView({ behavior: "smooth", block: "start" });
        }, 40);
      }
    }
    window.addEventListener("hashchange", checkHash);
    checkHash();
  }

  function initDocOutlineSpy() {
    if (document.documentElement.getAttribute("data-layout") !== "docs") return;
    var links = Array.prototype.slice.call(document.querySelectorAll(".doc-outline-body a[href^='#']"));
    if (!links.length) return;
    var pairs = [];
    links.forEach(function (a) {
      var id = decodeURIComponent(a.getAttribute("href").slice(1));
      var target = document.getElementById(id) || document.querySelector('a[name="' + CSS.escape(id) + '"]');
      if (target) pairs.push({ link: a, el: target });
    });
    if (!pairs.length) return;

    function syncOutline() {
      var best = pairs[0];
      for (var i = 0; i < pairs.length; i++) {
        if (pairs[i].el.getBoundingClientRect().top <= 116) {
          best = pairs[i];
        } else {
          break;
        }
      }
      pairs.forEach(function (p) {
        p.link.classList.toggle("is-active", p === best);
      });
    }
    window.addEventListener("scroll", syncOutline, { passive: true });
    syncOutline();
  }

  function scrollActiveSidebar() {
    if (document.documentElement.getAttribute("data-layout") === "landing") return;
    var active = document.querySelector('aside.aside .sb-row[aria-current="page"]');
    if (active) active.scrollIntoView({ block: "nearest" });
  }

  // ---------- Back-to-Top Scroll Progress FAB (aligned with klang / KUI) ----------
  function initBackToTopFab() {
    var backTop = document.querySelector("[data-back-top]");
    if (!backTop || backTop.dataset.bttBound) return;
    backTop.dataset.bttBound = "1";
    var ringFill = backTop.querySelector(".k-btt-ring-fill");
    var circ = 2 * Math.PI * 18.5;
    if (ringFill) {
      ringFill.style.strokeDasharray = circ.toFixed(2);
      ringFill.style.strokeDashoffset = circ.toFixed(2);
    }
    var rafId = 0;
    function sync() {
      rafId = 0;
      var y = window.scrollY || window.pageYOffset || 0;
      var max = Math.max(1, document.documentElement.scrollHeight - window.innerHeight);
      var visible = y > 320;
      backTop.classList.toggle("is-visible", visible);
      backTop.setAttribute("aria-hidden", visible ? "false" : "true");
      backTop.tabIndex = visible ? 0 : -1;
      if (ringFill) {
        var p = Math.min(1, Math.max(0, y / max));
        ringFill.style.strokeDashoffset = (circ * (1 - p)).toFixed(2);
      }
    }
    function scheduleSync() {
      if (!rafId) rafId = window.requestAnimationFrame(sync);
    }
    backTop.addEventListener("click", function () {
      var reduced = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
      window.scrollTo({ top: 0, behavior: reduced ? "auto" : "smooth" });
    });
    window.addEventListener("scroll", scheduleSync, { passive: true });
    window.addEventListener("resize", scheduleSync, { passive: true });
    sync();
  }

  // ---------- Full-Stack Framework Homepage Controls + klang-Aligned FLIP Scroll-Morphing Spotlight ----------
  function initScrollySpotlight(scrollyRoot) {
    var steps = Array.prototype.slice.call(scrollyRoot.querySelectorAll("[data-scrolly-step]"));
    var frames = Array.prototype.slice.call(scrollyRoot.querySelectorAll("[data-scrolly-frame]"));
    var dots = Array.prototype.slice.call(scrollyRoot.querySelectorAll("[data-scrolly-jump]"));
    var fileEl = scrollyRoot.querySelector("[data-scrolly-filename]") || document.getElementById("kb-scrolly-filename");
    var badgeEl = scrollyRoot.querySelector("[data-scrolly-badge]") || document.getElementById("kb-scrolly-badge");
    var captionEl = scrollyRoot.querySelector("[data-scrolly-caption]");
    var focusEl = scrollyRoot.querySelector("[data-scrolly-focus]");
    var progBar = scrollyRoot.querySelector("[data-scrolly-progress]");
    var statusEl = scrollyRoot.querySelector("[data-scrolly-status]") || document.getElementById("kb-scrolly-status-text");
    var copyBtn = scrollyRoot.querySelector("[data-scrolly-copy]") || document.getElementById("kb-scrolly-copy");
    var stageHost = scrollyRoot.querySelector("[data-scrolly-live]");
    if (!steps.length || !frames.length) return;

    var activeIdx = -1;
    var prefersReduced = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    var isEmbedded = scrollyRoot.classList.contains("kb-scrolly--embedded");
    var morphTimer = null;
    var currentSplit = null;

    function normKey(row) {
      var codeEl = row.querySelector("code");
      return (codeEl ? codeEl.textContent : row.textContent || "").replace(/\s+/g, " ").trim();
    }

    function setLinkedAnnotation(splitEl, annId) {
      if (!splitEl) return;
      var els = splitEl.querySelectorAll("[data-ann-id]");
      for (var i = 0; i < els.length; i++) {
        var el = els[i];
        el.classList.toggle("is-linked", !!annId && el.getAttribute("data-ann-id") === annId);
      }
    }

    function layoutMarginComments(splitEl) {
      if (!splitEl) return;
      var codeCol = splitEl.querySelector(".kb-scrolly-code-col");
      var listEl = splitEl.querySelector("[data-margin-list]");
      var svgEl = splitEl.querySelector(".kb-ann-svg");
      var cards = listEl ? Array.prototype.slice.call(listEl.querySelectorAll(".kb-margin-card")) : [];
      if (!codeCol || !listEl || !cards.length) return;

      var stacked = splitEl.clientWidth < 640;
      splitEl.classList.toggle("is-stacked", stacked);
      if (stacked) {
        if (svgEl) svgEl.innerHTML = "";
        listEl.style.minHeight = "";
        cards.forEach(function (c) { c.style.top = ""; });
        return;
      }

      var splitRect = splitEl.getBoundingClientRect();
      var listRect = listEl.getBoundingClientRect();
      var codeColRect = codeCol.getBoundingClientRect();
      if (splitRect.width <= 0) return;

      var prevBottom = 0;
      var placements = [];
      cards.forEach(function (card) {
        var ln = card.getAttribute("data-for-line");
        var row = codeCol.querySelector('.kb-cl[data-ln="' + ln + '"]');
        var targetTop = prevBottom;
        var rowMidY = 0;
        if (row) {
          var rowRect = row.getBoundingClientRect();
          rowMidY = (rowRect.top + rowRect.bottom) * 0.5 - splitRect.top;
          targetTop = Math.max(0, rowRect.top - listRect.top - 4);
        }
        var y = Math.max(targetTop, prevBottom);
        card.style.top = Math.round(y) + "px";
        var cardH = card.offsetHeight || 72;
        prevBottom = y + cardH + 10;
        placements.push({
          annId: card.getAttribute("data-ann-id") || "",
          card: card,
          row: row,
          rowMidY: rowMidY
        });
      });

      listEl.style.minHeight = Math.ceil(prevBottom + 4) + "px";

      if (!svgEl) return;
      var NS = "http://www.w3.org/2000/svg";
      svgEl.innerHTML = "";
      var updatedSplitRect = splitEl.getBoundingClientRect();
      var codeRight = codeColRect.right - updatedSplitRect.left;
      var midX = codeRight + 7;

      placements.forEach(function (p) {
        if (!p.row) return;
        var rowRect = p.row.getBoundingClientRect();
        var cardRect = p.card.getBoundingClientRect();
        var pin = p.row.querySelector(".kb-ann-pin");
        var y1 = (rowRect.top + rowRect.bottom) * 0.5 - updatedSplitRect.top;
        var x1 = codeRight - 4;
        if (pin) {
          var pr = pin.getBoundingClientRect();
          var pinRight = pr.right - updatedSplitRect.left + 4;
          if (pinRight > 8 && pinRight < codeRight - 2) {
            x1 = pinRight;
          }
        }
        var x2 = cardRect.left - updatedSplitRect.left - 1;
        var y2 = Math.min(
          cardRect.bottom - updatedSplitRect.top - 12,
          Math.max(cardRect.top - updatedSplitRect.top + 14, y1)
        );
        if (x2 <= x1 + 4) return;

        var d;
        var dy = y2 - y1;
        if (Math.abs(dy) <= 3) {
          d = "M " + x1.toFixed(1) + " " + y1.toFixed(1) + " H " + x2.toFixed(1);
        } else {
          var dir = dy > 0 ? 1 : -1;
          var r = Math.min(6, Math.abs(dy) * 0.5, Math.max(2, (x2 - midX) * 0.5));
          var elbowX = Math.max(x1 + r + 2, Math.min(midX, x2 - r - 2));
          d =
            "M " + x1.toFixed(1) + " " + y1.toFixed(1) +
            " H " + (elbowX - r).toFixed(1) +
            " Q " + elbowX.toFixed(1) + " " + y1.toFixed(1) + " " + elbowX.toFixed(1) + " " + (y1 + dir * r).toFixed(1) +
            " V " + (y2 - dir * r).toFixed(1) +
            " Q " + elbowX.toFixed(1) + " " + y2.toFixed(1) + " " + (elbowX + r).toFixed(1) + " " + y2.toFixed(1) +
            " H " + x2.toFixed(1);
        }

        var path = document.createElementNS(NS, "path");
        path.setAttribute("d", d);
        path.setAttribute("class", "kb-ann-path");
        path.setAttribute("data-ann-id", p.annId);
        svgEl.appendChild(path);

        var dot = document.createElementNS(NS, "circle");
        dot.setAttribute("cx", x1.toFixed(1));
        dot.setAttribute("cy", y1.toFixed(1));
        dot.setAttribute("r", "2.4");
        dot.setAttribute("class", "kb-ann-dot");
        dot.setAttribute("data-ann-id", p.annId);
        svgEl.appendChild(dot);
      });
    }

    function bindMarginInteractions(splitEl) {
      if (!splitEl) return;
      var pinnedId = "";
      var preEl = splitEl.querySelector(".kb-code-pre");
      if (preEl) {
        var preScrollRaf = 0;
        preEl.addEventListener("scroll", function () {
          if (!preScrollRaf) {
            preScrollRaf = window.requestAnimationFrame(function () {
              preScrollRaf = 0;
              layoutMarginComments(splitEl);
            });
          }
        }, { passive: true });
      }

      var interactive = splitEl.querySelectorAll(".kb-cl.has-ann, .kb-margin-card");
      Array.prototype.slice.call(interactive).forEach(function (node) {
        var annId = node.getAttribute("data-ann-id");
        if (!annId) return;
        node.addEventListener("mouseenter", function () {
          setLinkedAnnotation(splitEl, annId);
        });
        node.addEventListener("mouseleave", function () {
          setLinkedAnnotation(splitEl, pinnedId);
        });
        node.addEventListener("focusin", function () {
          setLinkedAnnotation(splitEl, annId);
        });
        node.addEventListener("focusout", function () {
          setLinkedAnnotation(splitEl, pinnedId);
        });
        node.addEventListener("click", function () {
          pinnedId = pinnedId === annId ? "" : annId;
          setLinkedAnnotation(splitEl, pinnedId);
        });
      });
    }

    function morphToFrame(targetFrame, animate) {
      if (!stageHost) {
        frames.forEach(function (f) {
          var isOn = f === targetFrame;
          f.hidden = !isOn;
          f.classList.toggle("is-active", isOn);
        });
        return;
      }

      var prevCodeCol = stageHost.querySelector(".kb-scrolly-code-col") || stageHost;
      var prevPre = prevCodeCol.querySelector(".kb-code-pre");
      var oldMap = {};
      var oldRects = [];
      var prevColRect = prevCodeCol.getBoundingClientRect();

      if (animate && !prefersReduced && prevPre) {
        var oldRows = Array.prototype.slice.call(prevPre.querySelectorAll(".kb-cl"));
        var occ = {};
        oldRows.forEach(function (row) {
          var k = normKey(row);
          if (!k) return;
          var n = occ[k] || 0;
          occ[k] = n + 1;
          var key = k + "#" + n;
          var r = row.getBoundingClientRect();
          oldMap[key] = { top: r.top - prevColRect.top, row: row };
          oldRects.push({ key: key, top: r.top - prevColRect.top, row: row });
        });
      }

      // Clone target split stage (pure code column + Word margin comment rail) into live morphing stage
      var nextSplit = targetFrame.querySelector(".kb-scrolly-stage-split");
      if (!nextSplit) return;
      var clonedSplit = nextSplit.cloneNode(true);
      var codeCol = clonedSplit.querySelector(".kb-scrolly-code-col");
      var clonedPre = clonedSplit.querySelector(".kb-code-pre");
      if (!codeCol || !clonedPre) return;

      var matchedOldKeys = {};
      var newRows = Array.prototype.slice.call(clonedPre.querySelectorAll(".kb-cl"));
      var newCards = Array.prototype.slice.call(clonedSplit.querySelectorAll(".kb-margin-card"));

      var newOcc = {};
      var newRowMeta = newRows.map(function (row) {
        var k = normKey(row);
        var n = newOcc[k] || 0;
        newOcc[k] = n + 1;
        var key = k ? (k + "#" + n) : "";
        var match = key && oldMap[key] ? oldMap[key] : null;
        if (match) matchedOldKeys[key] = true;
        return { row: row, match: match };
      });

      // Spawn ghost overlay inside code column for exiting lines
      var ghostLayer = null;
      if (animate && !prefersReduced && oldRects.length) {
        ghostLayer = document.createElement("div");
        ghostLayer.className = "kb-morph-ghost-layer";
        oldRects.forEach(function (item) {
          if (matchedOldKeys[item.key]) return;
          var g = item.row.cloneNode(true);
          g.classList.add("kb-morph-ghost");
          g.style.top = item.top + "px";
          ghostLayer.appendChild(g);
        });
      }

      var prevHeight = stageHost.offsetHeight;
      stageHost.innerHTML = "";
      stageHost.appendChild(clonedSplit);
      currentSplit = clonedSplit;
      if (ghostLayer && ghostLayer.childNodes.length) {
        codeCol.appendChild(ghostLayer);
      }

      bindMarginInteractions(clonedSplit);
      layoutMarginComments(clonedSplit);

      if (!animate || prefersReduced) {
        stageHost.style.minHeight = "";
        window.requestAnimationFrame(function () {
          layoutMarginComments(clonedSplit);
        });
        return;
      }

      // Smooth container height transition
      var nextHeight = clonedSplit.offsetHeight;
      if (prevHeight > 0 && nextHeight > 0 && Math.abs(prevHeight - nextHeight) > 4) {
        stageHost.style.minHeight = prevHeight + "px";
        void stageHost.offsetHeight;
        stageHost.style.minHeight = nextHeight + "px";
      }

      // FLIP: glide persisting lines from old Y -> new Y, stagger enter newly added lines & margin cards
      var newColRect = codeCol.getBoundingClientRect();
      var enterCount = 0;
      newRowMeta.forEach(function (item) {
        var r = item.row;
        if (item.match) {
          var newTop = r.getBoundingClientRect().top - newColRect.top;
          var dy = item.match.top - newTop;
          if (Math.abs(dy) > 1) {
            r.style.transition = "none";
            r.style.transform = "translateY(" + dy.toFixed(1) + "px)";
            item.needsGlide = true;
          }
        } else {
          var delay = Math.min(enterCount * 18, 140);
          enterCount += 1;
          r.style.setProperty("--enter-delay", delay + "ms");
          r.classList.add("kb-morph-enter");
        }
      });

      newCards.forEach(function (card, ci) {
        card.style.setProperty("--enter-delay", (85 + ci * 55) + "ms");
        card.classList.add("kb-morph-enter");
      });

      // Force layout flush, then trigger FLIP glide + enter + ghost exit simultaneously
      void stageHost.offsetHeight;
      window.requestAnimationFrame(function () {
        newRowMeta.forEach(function (item) {
          if (item.needsGlide) {
            item.row.style.transition =
              "transform 420ms cubic-bezier(0.22, 1, 0.36, 1), opacity 280ms ease, background-color 280ms ease, border-color 280ms ease";
            item.row.style.transform = "translateY(0)";
          } else if (item.row.classList.contains("kb-morph-enter")) {
            item.row.classList.add("kb-morph-enter-active");
          }
        });
        newCards.forEach(function (card) {
          card.classList.add("kb-morph-enter-active");
        });
        if (ghostLayer) {
          Array.prototype.slice.call(ghostLayer.children).forEach(function (g) {
            g.classList.add("is-leaving");
          });
        }
      });

      if (morphTimer) window.clearTimeout(morphTimer);
      morphTimer = window.setTimeout(function () {
        if (ghostLayer && ghostLayer.parentNode) ghostLayer.parentNode.removeChild(ghostLayer);
        newRowMeta.forEach(function (item) {
          item.row.style.transition = "";
          item.row.style.transform = "";
          item.row.classList.remove("kb-morph-enter", "kb-morph-enter-active");
        });
        newCards.forEach(function (card) {
          card.classList.remove("kb-morph-enter", "kb-morph-enter-active");
        });
        stageHost.style.minHeight = "";
        layoutMarginComments(clonedSplit);
      }, 480);
    }

    function activateStep(idx, animate) {
      if (idx < 0 || idx >= frames.length || idx === activeIdx) return;
      var shouldAnim = animate !== false && activeIdx !== -1;
      activeIdx = idx;
      steps.forEach(function (s, i) { s.classList.toggle("is-active", i === idx); });
      dots.forEach(function (d, i) { d.classList.toggle("is-active", i === idx); });
      var cur = frames[idx];
      morphToFrame(cur, shouldAnim);
      if (cur) {
        if (fileEl) fileEl.textContent = cur.getAttribute("data-filename") || "";
        if (badgeEl) badgeEl.textContent = cur.getAttribute("data-badge") || "";
        if (captionEl) captionEl.textContent = cur.getAttribute("data-caption") || "";
        if (focusEl) focusEl.textContent = cur.getAttribute("data-focus-range") || "";
        if (statusEl) statusEl.textContent = cur.getAttribute("data-status") || "";
        if (copyBtn) copyBtn.setAttribute("data-kb-copy", cur.getAttribute("data-raw") || "");
      }
      if (progBar) {
        var pct = ((idx + 1) / frames.length) * 100;
        progBar.style.width = pct.toFixed(2) + "%";
      }
    }

    steps.forEach(function (step, idx) {
      step.addEventListener("click", function (e) {
        if (e.target && e.target.closest("a")) return;
        activateStep(idx, true);
      });
      step.addEventListener("keydown", function (e) {
        if (e.key === "Enter" || e.key === " ") {
          e.preventDefault();
          activateStep(idx, true);
        } else if (e.key === "ArrowDown" && idx + 1 < steps.length) {
          e.preventDefault();
          activateStep(idx + 1, true);
          steps[idx + 1].focus();
        } else if (e.key === "ArrowUp" && idx > 0) {
          e.preventDefault();
          activateStep(idx - 1, true);
          steps[idx - 1].focus();
        }
      });
    });

    dots.forEach(function (dot, idx) {
      dot.addEventListener("click", function () {
        activateStep(idx, true);
        if (!isEmbedded && steps[idx] && window.innerWidth > 1020) {
          steps[idx].scrollIntoView({ behavior: "smooth", block: "center" });
        }
      });
    });

    // Continuous viewport-center scroll tracking (smoothly morphs as user scrolls through steps)
    var scrollRaf = 0;
    function syncByScroll() {
      scrollRaf = 0;
      if (isEmbedded || window.innerWidth <= 1020) return;
      var rootRect = scrollyRoot.getBoundingClientRect();
      if (rootRect.bottom < 0 || rootRect.top > window.innerHeight) return;
      var targetY = window.innerHeight * 0.42;
      var bestIdx = activeIdx >= 0 ? activeIdx : 0;
      var bestDist = Infinity;
      steps.forEach(function (s, i) {
        var r = s.getBoundingClientRect();
        var mid = (r.top + r.bottom) * 0.5;
        var dist = Math.abs(mid - targetY);
        if (dist < bestDist) {
          bestDist = dist;
          bestIdx = i;
        }
      });
      activateStep(bestIdx, true);
    }

    window.addEventListener("scroll", function () {
      if (!scrollRaf) scrollRaf = window.requestAnimationFrame(syncByScroll);
    }, { passive: true });

    var resizeRaf = 0;
    window.addEventListener("resize", function () {
      if (!resizeRaf) {
        resizeRaf = window.requestAnimationFrame(function () {
          resizeRaf = 0;
          if (currentSplit) layoutMarginComments(currentSplit);
        });
      }
    }, { passive: true });

    if (document.fonts && document.fonts.ready) {
      document.fonts.ready.then(function () {
        if (currentSplit) layoutMarginComments(currentSplit);
      });
    }

    // Initial non-animated mount
    frames.forEach(function (f) { f.hidden = true; });
    activateStep(0, false);
  }

  // ---------- Interactive 5-Dimension Pure-K k3s (07c86d3) vs Go K3s Explorer ----------
  function initRustBenchExplorer() {
    var root = document.getElementById("kb-rust-bench");
    if (!root) return;
    var rowsEl = document.getElementById("kb-rust-rows");
    var tabs = Array.prototype.slice.call(root.querySelectorAll("[data-rust-dim]"));
    if (!rowsEl || !tabs.length) return;

    var DATA = {
      efficiency: {
        maxRatio: 30.0,
        baseName: "Go K3s",
        items: [
          { name: "AMD EPYC 5-Round Mixed Mem (250 QPS)", subZh: "250 QPS 混合写入 (--write-every 10) · 5 轮区间 27.29×–28.35×", subEn: "250 QPS mixed (--write-every 10) · 5-round range 27.29×–28.35×", k3s: "13.6 QPS/MiB", base: "0.49 QPS/MiB", ratio: 27.82 },
          { name: "Intel Xeon Mixed Mem (250 QPS)", subZh: "纯 K 18.73 MiB PSS (P99 0.627 ms) vs Go 509.13 MiB", subEn: "Pure-K 18.73 MiB PSS (P99 0.627 ms) vs Go 509.13 MiB", k3s: "13.35 QPS/MiB", base: "0.49 QPS/MiB", ratio: 27.18 },
          { name: "AMD EPYC 5-Round Pure Read Mem", subZh: "250 QPS 纯读 · 5 轮内存效率 25.67×–26.53× · P99 0.549–0.642 ms", subEn: "250 QPS read · 5-round Mem efficiency 25.67×–26.53× · P99 0.55–0.64 ms", k3s: "14.1 QPS/MiB", base: "0.54 QPS/MiB", ratio: 26.10 },
          { name: "AMD EPYC 5-Round Pure Read CPU", subZh: "250 QPS 纯读 · 5 轮 CPU 效率 15.48×–17.50×", subEn: "250 QPS read · 5-round CPU efficiency 15.48×–17.50×", k3s: "16.5× req/CPU-s", base: "1.0× baseline", ratio: 16.49 },
          { name: "Intel Xeon Mixed CPU (250 QPS)", subZh: "纯 K 1.66 s CPU (写 P99 1.92 ms) vs Go 25.57 s (写 P99 10.64 ms)", subEn: "Pure-K 1.66 s CPU (write P99 1.92 ms) vs Go 25.57 s (10.64 ms)", k3s: "9,050 req/CPU-s", base: "587 req/CPU-s", ratio: 15.42 }
        ]
      },
      readtail: {
        maxRatio: 56.0,
        baseName: "Go K3s",
        items: [
          { name: "EPYC 32C · process-32 Read QPS", subZh: "纯 K P99 0.991 ms (P99.9 1.188 ms) vs Go 54.77 ms · 0 错误", subEn: "Pure-K P99 0.991 ms (P99.9 1.188 ms) vs Go 54.77 ms · 0 errors", k3s: "52,481 QPS", base: "986 QPS", ratio: 53.23 },
          { name: "EPYC 32C · process-8 Read QPS", subZh: "纯 K P99 0.411 ms (P50 0.281 ms) vs Go 7.57 ms · 0 错误", subEn: "Pure-K P99 0.411 ms (P50 0.281 ms) vs Go 7.57 ms · 0 errors", k3s: "28,542 QPS", base: "1,435 QPS", ratio: 19.89 },
          { name: "Xeon 8C · process-32 Read QPS", subZh: "纯 K P99 2.486 ms vs Go 44.16 ms (-94.4% P99) · 0 错误", subEn: "Pure-K P99 2.486 ms vs Go 44.16 ms (-94.4% P99) · 0 errors", k3s: "27,491 QPS", base: "1,795 QPS", ratio: 15.32 },
          { name: "Xeon 8C · process-8 Read QPS", subZh: "纯 K P99 0.629 ms (P99.9 1.035 ms) vs Go 8.52 ms · 0 错误", subEn: "Pure-K P99 0.629 ms (P99.9 1.035 ms) vs Go 8.52 ms · 0 errors", k3s: "22,528 QPS", base: "1,695 QPS", ratio: 13.29 },
          { name: "Xeon 8C · Keep-Alive 1T Read", subZh: "单连接 P50 0.12 ms / P99 0.14 ms vs Go 1.36 ms / 1.92 ms", subEn: "Single-conn P50 0.12 ms / P99 0.14 ms vs Go 1.36 / 1.92 ms", k3s: "8,091 QPS", base: "717 QPS", ratio: 11.29 }
        ]
      },
      tls: {
        maxRatio: 32.0,
        baseName: "Go K3s",
        items: [
          { name: "EPYC 32C · Idle Memory (PSS)", subZh: "纯 K 12.63 MiB PSS (12.50 MiB RSS) vs Go 371.01 MiB PSS", subEn: "Pure-K 12.63 MiB PSS (12.50 MiB RSS) vs Go 371.01 MiB PSS", k3s: "12.63 MiB", base: "371.01 MiB", ratio: 29.38 },
          { name: "Xeon 8C · Idle Memory (PSS)", subZh: "纯 K 12.09 MiB PSS (14.00 MiB RSS) vs Go 349.91 MiB PSS", subEn: "Pure-K 12.09 MiB PSS (14.00 MiB RSS) vs Go 349.91 MiB PSS", k3s: "12.09 MiB", base: "349.91 MiB", ratio: 28.94 },
          { name: "EPYC 32C · Cold Start Median", subZh: "冷启动至 HTTPS /api/v1 就绪 · 135.7 ms vs Go 2,711.5 ms", subEn: "Cold start to HTTPS /api/v1 ready · 135.7 ms vs Go 2,711.5 ms", k3s: "135.7 ms", base: "2,711.5 ms", ratio: 19.98 },
          { name: "Xeon 8C · Cold Start Median", subZh: "冷启动中位数 104.9 ms (102.9–124.1 ms) vs Go 2,038.7 ms", subEn: "Cold start median 104.9 ms (102.9–124.1 ms) vs Go 2,038.7 ms", k3s: "104.9 ms", base: "2,038.7 ms", ratio: 19.43 },
          { name: "Xeon 8C · Fresh Pure-K TLS 1.3 (1T)", subZh: "P50 2.12 ms / P99 2.50 ms vs Go P99 100.1 ms · Resumption 751.5 QPS", subEn: "P50 2.12 ms / P99 2.50 ms vs Go P99 100.1 ms · Resumption 751.5 QPS", k3s: "467.4 QPS", base: "163.9 QPS", ratio: 2.85 }
        ]
      },
      burst: {
        maxRatio: 10.5,
        baseName: "GA SLA",
        items: [
          { name: "10 Real krun+knix Pods Ready", subZh: "并发 POST 至唯一 HTTP 响应 · 1.995 MiB/Pod · fd_delta = 0", subEn: "Parallel POST to unique HTTP reply · 1.995 MiB/Pod · fd_delta = 0", k3s: "0.786 s", base: "< 8.0 s SLA", ratio: 10.18 },
          { name: "50 Real krun+knix Pods Ready", subZh: "并发 POST 至唯一 HTTP 响应 · 1.395 MiB/Pod · fd_delta = 0", subEn: "Parallel POST to unique HTTP reply · 1.395 MiB/Pod · fd_delta = 0", k3s: "2.623 s", base: "< 8.0 s SLA", ratio: 3.05 },
          { name: "100-Pod 3-Round Median Memory", subZh: "3 轮实测 1.226 / 1.187 / 1.166 MiB/Pod · 0 FD 泄漏", subEn: "3 rounds: 1.226 / 1.187 / 1.166 MiB/Pod · 0 FD leaks", k3s: "1.187 MiB", base: "≤ 2.0 MiB", ratio: 1.68 },
          { name: "100-Pod 3-Round Median Ready", subZh: "3 轮实测 5.741 / 6.204 / 5.321 s · 全程零孤儿进程", subEn: "3 rounds: 5.741 / 6.204 / 5.321 s · 0 orphan processes", k3s: "5.741 s", base: "< 8.0 s SLA", ratio: 1.39 }
        ]
      },
      ha: {
        maxRatio: 18.0,
        baseName: "30s SLA",
        items: [
          { name: "Old Leader Rejoin Catch-Up (10/10)", subZh: "3 节点 Raft 10 轮最坏重入追平 25/25 写入 · 1.44–1.80 s", subEn: "10-round worst-case old-leader rejoin (25/25 writes) · 1.44–1.80 s", k3s: "1.80 s max", base: "≤ 30.0 s", ratio: 16.67 },
          { name: "Full-Site DR Wipe & Restore (RTO)", subZh: "在线 gzip 快照 -> 删库 -> 全新目录恢复验证 · RPO = 0 丢失", subEn: "Online gzip snapshot -> wipe -> fresh-dir restore · RPO = 0 lost", k3s: "0.217 s", base: "RPO = 0", ratio: 15.00 },
          { name: "Leader SIGKILL Failover (10/10)", subZh: "10 轮强杀选主 4.22–4.76 s · 累计 0/250 已确认写入丢失", subEn: "10-round SIGKILL election 4.22–4.76 s · 0/250 writes lost", k3s: "4.76 s max", base: "≤ 30.0 s", ratio: 6.30 },
          { name: "Post-Failover First 10 Writes (10/10)", subZh: "10 轮切主后完成 10 次强一致仲裁写入最坏 14.59 s (12.94–14.59 s)", subEn: "10-round worst-case 10 quorum writes post-failover (12.94–14.59 s)", k3s: "14.59 s max", base: "≤ 30.0 s", ratio: 2.06 }
        ]
      }
    };

    var curDim = "efficiency";
    function renderDim(dim) {
      curDim = dim;
      var group = DATA[dim] || DATA.efficiency;
      var zh = isZh();
      var maxVal = group.maxRatio;
      var basePct = (1.0 / maxVal) * 100;
      var baseName = group.baseName || "Go K3s";
      rowsEl.innerHTML = group.items.map(function (it) {
        var pct = Math.min(100, (it.ratio / maxVal) * 100);
        return (
          '<div class="kb-rust-row">' +
            '<div class="kb-rust-name">' + it.name + '<small>' + (zh ? it.subZh : it.subEn) + '</small></div>' +
            '<div class="kb-rust-track">' +
              '<div class="kb-rust-baseline" style="left:' + basePct.toFixed(1) + '%" title="' + baseName + ' = 1.00x">' +
                '<span class="kb-rust-baseline-lbl">' + baseName + ' 1.0x</span>' +
              '</div>' +
              '<div class="kb-rust-fill" style="width:0%" data-target-w="' + pct.toFixed(1) + '%"></div>' +
            '</div>' +
            '<div class="kb-rust-metrics">' +
              '<span><b>k3s</b><em>' + it.k3s + '</em></span>' +
              '<span class="is-rust"><b>' + baseName + '</b><em>' + it.base + '</em></span>' +
            '</div>' +
            '<div class="kb-rust-ratio">' + it.ratio.toFixed(2) + 'x</div>' +
          '</div>'
        );
      }).join("");

      window.requestAnimationFrame(function () {
        rowsEl.querySelectorAll(".kb-rust-fill[data-target-w]").forEach(function (bar) {
          bar.style.width = bar.getAttribute("data-target-w");
        });
      });
    }

    tabs.forEach(function (btn) {
      btn.addEventListener("click", function () {
        var dim = btn.getAttribute("data-rust-dim");
        tabs.forEach(function (b) { b.setAttribute("aria-pressed", b === btn ? "true" : "false"); });
        renderDim(dim);
      });
    });

    renderDim("efficiency");
  }

  function initFrameworkHome() {
    // 1. Initialize ALL klang-aligned FLIP Scroll-Morphing Code Spotlights
    document.querySelectorAll("[data-kb-scrolly]").forEach(initScrollySpotlight);

    // 2. Interactive 5-Dimension kfik vs Traefik & Rust Explorer
    initRustBenchExplorer();

    // 3. Subsystem Layer Filter
    var filterBtns = document.querySelectorAll("[data-pkg-filter]");
    var pkgCards = document.querySelectorAll("#kb-pkg-grid [data-pkg-cat]");
    if (filterBtns.length && pkgCards.length) {
      filterBtns.forEach(function (btn) {
        btn.addEventListener("click", function () {
          var cat = btn.getAttribute("data-pkg-filter");
          filterBtns.forEach(function (b) {
            b.setAttribute("aria-pressed", b === btn ? "true" : "false");
          });
          pkgCards.forEach(function (card) {
            card.hidden = (cat !== "all" && card.getAttribute("data-pkg-cat") !== cat);
          });
        });
      });
    }

    // 4. Copy buttons on syntax-highlighted code windows
    document.querySelectorAll("[data-kb-copy]").forEach(function (btn) {
      btn.addEventListener("click", function () {
        var text = btn.getAttribute("data-kb-copy") || "";
        copyText(
          text,
          btn,
          isZh() ? "代码已复制" : "Code copied"
        );
      });
    });
  }

  function initMermaid() {
    var nodes = Array.prototype.slice.call(document.querySelectorAll(".doc-body .mermaid"));
    if (!nodes.length) return;
    nodes.forEach(function (el) {
      if (!el.getAttribute("data-mermaid-src")) {
        el.setAttribute("data-mermaid-src", (el.textContent || "").trim());
      }
    });

    var renderSeq = 0;
    function getMermaidConfig() {
      var dark = document.documentElement.getAttribute("data-theme") === "dark";
      return {
        startOnLoad: false,
        securityLevel: "loose",
        theme: "base",
        flowchart: { htmlLabels: true, curve: "basis", useMaxWidth: true, nodeSpacing: 36, rankSpacing: 46 },
        themeVariables: dark ? {
          darkMode: true,
          background: "#111216",
          primaryColor: "#1b1d24",
          primaryTextColor: "#f4f5f8",
          primaryBorderColor: "#3a3f4e",
          lineColor: "#8b92a6",
          secondaryColor: "#16181f",
          tertiaryColor: "#1f222b",
          edgeLabelBackground: "#16181f",
          fontFamily: "var(--font)"
        } : {
          darkMode: false,
          background: "#ffffff",
          primaryColor: "#fafafa",
          primaryTextColor: "#18181b",
          primaryBorderColor: "#d4d4d8",
          lineColor: "#52525b",
          secondaryColor: "#f4f4f5",
          tertiaryColor: "#ffffff",
          edgeLabelBackground: "#ffffff",
          fontFamily: "var(--font)"
        }
      };
    }

    function renderAll() {
      if (!window.mermaid) return;
      try {
        window.mermaid.initialize(getMermaidConfig());
      } catch (e) {
        return;
      }
      nodes.forEach(function (el, idx) {
        var src = el.getAttribute("data-mermaid-src") || "";
        if (!src) return;
        renderSeq += 1;
        var uid = "k3s-mmd-" + renderSeq + "-" + idx;
        try {
          var p = window.mermaid.render(uid, src);
          Promise.resolve(p).then(function (res) {
            if (res && res.svg) {
              el.innerHTML = res.svg;
              el.classList.add("is-rendered");
            }
          }).catch(function () {});
        } catch (e) {}
      });
    }

    function loadScript(urls, i) {
      if (window.mermaid) {
        renderAll();
        return;
      }
      if (i >= urls.length) return;
      var s = document.createElement("script");
      s.src = urls[i];
      s.async = true;
      s.onload = function () { renderAll(); };
      s.onerror = function () { loadScript(urls, i + 1); };
      document.head.appendChild(s);
    }

    loadScript([
      "https://cdn.jsdelivr.net/npm/mermaid@11/dist/mermaid.min.js",
      "https://unpkg.com/mermaid@11/dist/mermaid.min.js"
    ], 0);

    var mo = new MutationObserver(function () { renderAll(); });
    mo.observe(document.documentElement, { attributes: true, attributeFilter: ["data-theme"] });
  }

  function init() {
    initTheme();
    initAccent();
    initKenseMegaNav();
    initMobileNav();
    enhanceCodeBlocks();
    initMermaid();
    enhanceTables();
    initAtlasAndLightbox();
    initHeroReelAndCmds();
    initFrameworkHome();
    initBackToTopFab();
    initLiveStudio();
    initBenchExplorer();
    initLanguageDropdown();
    initFullSpecHash();
    initDocOutlineSpy();
    scrollActiveSidebar();
    syncAllPillBars(false);
    window.addEventListener("resize", function () { syncAllPillBars(false); }, { passive: true });
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
