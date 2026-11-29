/*
 * HexSight Paste Guard. Runs on four AI chat sites only. When someone pastes text that holds a
 * key, wallet words, a wallet key, a card number or a US Social Security number, it holds the
 * paste and asks first. It names the kind of thing only, never the text itself.
 *
 * It asks for no permissions, has no background worker and makes no network calls. Everything
 * happens in the page, at the moment of the paste, and nothing is stored.
 *
 * Loaded after detect-bip39.js, detect-keys.js, detect.js (window.HexSightDetect) and mask.js
 * (window.HexSightMask). In Node, tests require it and get the same functions.
 *
 * The warning has a third button, "Paste with it hidden". It runs the mask engine on the paste and
 * puts the masked plain text where the cursor was. The key the engine makes (which placeholder was
 * which) is dropped on the spot: the add-on stores nothing, so it cannot put values back.
 */
(function (root, factory) {
  if (typeof module === "object" && module.exports) module.exports = factory(require("./detect.js"));
  else {
    var api = factory(root.HexSightDetect);
    root.HexSightGuard = api;
    if (root.document && root.addEventListener) api.install(root);
  }
})(typeof self !== "undefined" ? self : this, function (D) {
  "use strict";

  // Big pastes are read in pieces, like the detector asks. Past this, the rest is not checked,
  // so the page never freezes for long. Counting stops at MOST finds ("50 or more").
  var MAX_READ = 2000000;
  var MOST = 50;
  var SHORTEST = 9;  // nothing the guard looks for is shorter than this
  // The note after "Paste with it hidden" stays up this long. The site address is the one the rest
  // of HexSight uses. The add-on only shows it as a link; it never loads it.
  var NOTE_MS = 4000;
  var GUARD_PAGE = "https://hexsight.vercel.app/guard";

  // A card number with no spaces or dashes and no card words near it could be an order or row
  // ID in pasted code, logs or a spreadsheet. The detector has already checked the card checksum
  // and a known card prefix, so such a number counts here too, unless it sits where an ID would:
  // after a colon, equals sign, comma, tab, quote or bracket, before a closing one, in a line with
  // a tab (a spreadsheet row), under a header that names an ID, or just after a word like order,
  // tracking, invoice or id. Grouped numbers and numbers near card words always count.
  var ID_WORDS = "order|orders|tracking|track|invoice|ref|reference|confirmation|ticket|serial|sku|transaction|txn|shipment|parcel|package|receipt|barcode|upc|isbn|record|batch|account|acct|id";
  var ID_BEFORE = new RegExp("(?:[:=,\\t\"'`\\[({<>|]\\s*|\\b(?:" + ID_WORDS + ")\\b[^\\n\\d]{0,12}|_id\\W{0,6})$", "i");
  var ID_HEADER = new RegExp("\\b(?:" + ID_WORDS + ")\\b|_id\\b", "i");
  var BARE_NUMBER_LINE = /^[ \t]*[\d -]+[ \t]*$/;
  // The line holding piece[start, end), looked up inside a slice of 300 characters either side so
  // a huge paste with no line breaks stays fast. Returns the line's start and end in piece.
  function lineOf(piece, start, end) {
    var lo = Math.max(0, start - 300), seg = piece.slice(lo, end + 300);
    var a = seg.lastIndexOf("\n", start - lo - 1) + 1, b = seg.indexOf("\n", end - lo);
    return [lo + a, b < 0 ? lo + seg.length : lo + b];
  }
  // A number alone on its line, under a header line that names an ID (a one-column paste). The
  // answer for each line walked past is kept, so a long column is read once, not once per row.
  var memo = { piece: null, at: {} };
  function underIdHeader(piece, start, end) {
    var ln = lineOf(piece, start, end), cur = ln[0];
    if (!BARE_NUMBER_LINE.test(piece.slice(cur, ln[1]))) return false;
    if (memo.piece !== piece) memo = { piece: piece, at: {} };
    var seen = [], res = false;
    for (;;) {
      if (memo.at[cur] !== undefined) { res = memo.at[cur]; break; }
      seen.push(cur);
      if (cur <= 0) break;
      var pb = cur - 1, pl = lineOf(piece, pb, pb), line = piece.slice(pl[0], pb);
      if (line.length > 300) break;
      if (!BARE_NUMBER_LINE.test(line)) { res = line.length < 80 && ID_HEADER.test(line); break; }
      cur = pl[0];
    }
    for (var i = 0; i < seen.length; i++) memo.at[seen[i]] = res;
    return res;
  }
  function firm(f, piece) {
    if (f.tier === "possible" || f.test) return false;
    if (f.kind === "card" && f.tier !== "strong" && !/[ -]/.test(piece.slice(f.start, f.end))) {
      if (ID_BEFORE.test(piece.slice(Math.max(0, f.start - 40), f.start))) return false;
      if (/^[,\t"'`\])}>|;]/.test(piece.slice(f.end, f.end + 1))) return false;
      var ln = lineOf(piece, f.start, f.end);
      if (piece.slice(ln[0], ln[1]).indexOf("\t") >= 0) return false;
      if (underIdHeader(piece, f.start, f.end)) return false;
    }
    return true;
  }

  // What this text holds: counts by kind, and the services of any keys. Never the text.
  function check(text) {
    text = String(text || "");
    var out = { n: 0, kinds: {}, order: [], services: [], cut: text.length > MAX_READ, more: false, seedCut: 0 };
    if (text.length < SHORTEST) return out;
    var end = Math.min(text.length, MAX_READ), step = D.MAX_TEXT - D.OVERLAP, seen = {};
    for (var at = 0; at < end; at += step) {
      var piece = text.slice(at, Math.min(end, at + D.MAX_TEXT));
      var finds = D.detect(piece, { profile: "guard" });
      // Seed phrase matches past the scan's cap. Pieces overlap (the last one is only the tail of the
      // paste), so take the biggest count, never a sum that would count a phrase twice.
      if (finds.seedCut) out.seedCut = Math.max(out.seedCut, finds.seedCut);
      for (var i = 0; i < finds.length; i++) {
        var f = finds[i];
        if (!firm(f, piece)) continue;
        if (out.n >= MOST) { out.more = true; break; }
        // A find that sits in the overlap shows up in two pieces: count it once.
        var key = f.kind + ":" + (at + f.start);
        if (seen[key]) continue;
        seen[key] = 1;
        if (!out.kinds[f.kind]) { out.kinds[f.kind] = 0; out.order.push(f.kind); }
        out.kinds[f.kind]++;
        out.n++;
        if (f.service && out.services.indexOf(f.service) < 0) out.services.push(f.service);
      }
      if (out.more || at + D.MAX_TEXT >= end) break;
    }
    memo = { piece: null, at: {} }; // do not keep a big paste in memory
    return out;
  }

  function article(s) { return /^[aeiou]/i.test(s) ? "an " + s : "a " + s; }
  function label(kind, n) { var k = D.KINDS[kind]; return k ? (n === 1 ? k.one : k.many) : "private thing"; }

  // The words on the warning, from a check() result.
  function words(r) {
    var head, what;
    if (!r.n && r.seedCut) {
      // Nothing firm was found, but the scan stopped at its cap, so it cannot say none is real.
      return {
        head: "This paste holds more wallet word lists than HexSight checks.",
        body: "HexSight stopped after " + D.MAX_SEEDS + " seed phrase matches, so it cannot tell if a real one is in here. A chat keeps what you paste in its history.",
        foot: "HexSight Paste Guard catches keys and numbers with set shapes, not everything. Nothing leaves this page. " + r.seedCut + " more " + (r.seedCut === 1 ? "match was" : "matches were") + " not checked.",
      };
    }
    if (r.order.length === 1 && r.n === 1) {
      var k = r.order[0], svc = k === "api-key" && r.services.length === 1 ? D.serviceName(r.services[0]) : "";
      head = svc && svc !== "API key" ? "This looks like a secret: " + svc + "." : "This looks like " + article(label(k, 1)) + ".";
    } else if (r.more) {
      head = "This holds " + MOST + " or more private things.";
    } else {
      var parts = r.order.map(function (k) { return r.kinds[k] + " " + label(k, r.kinds[k]); });
      head = "This holds " + r.n + " private things: " + parts.join(", ") + ".";
    }
    what = D.KINDS[r.order[0]] ? D.KINDS[r.order[0]].what : "";
    return {
      head: head,
      body: (what ? what + " " : "") + "A chat keeps what you paste in its history.",
      foot: "HexSight Paste Guard catches keys and numbers with set shapes, not everything. Nothing leaves this page." +
        (r.cut ? " This paste was very long, so only its start was checked." : "") +
        (r.seedCut ? " Stopped after " + D.MAX_SEEDS + " seed phrase matches. " + r.seedCut + " more " + (r.seedCut === 1 ? "was" : "were") + " not checked." : ""),
    };
  }

  var CSS = [
    ":host { all: initial; }",
    ".wrap { position: fixed; left: 50%; bottom: 24px; transform: translateX(-50%); z-index: 2147483647;",
    "  width: min(440px, calc(100vw - 32px)); box-sizing: border-box; padding: 18px 18px 14px; border-radius: 16px;",
    "  background: #111114; color: #f8f6ef; border: 1px solid #2c2c34;",
    "  box-shadow: 0 1px 0 rgba(255,255,255,.06) inset, 0 24px 60px -20px rgba(0,0,0,.8);",
    "  font: 15px/1.45 ui-sans-serif, system-ui, -apple-system, 'Segoe UI', Roboto, sans-serif; text-align: left;",
    "  animation: rise .18s ease-out; }",
    "@keyframes rise { from { opacity: 0; transform: translate(-50%, 10px); } to { opacity: 1; transform: translate(-50%, 0); } }",
    "@media (prefers-reduced-motion: reduce) { .wrap { animation: none; } }",
    ".top { display: flex; gap: 10px; align-items: flex-start; }",
    ".mark { flex: none; width: 22px; height: 22px; margin-top: 1px; }",
    "h2 { margin: 0; font-size: 17px; line-height: 1.25; font-weight: 800; letter-spacing: -.01em; color: #f8f6ef; }",
    "p { margin: 8px 0 0; color: #c9c6bc; }",
    ".row { display: flex; gap: 8px; margin-top: 14px; flex-wrap: wrap; }",
    "button { font-family: inherit; font-size: 14px; font-weight: 700; line-height: 1; padding: 11px 16px; border-radius: 10px; cursor: pointer; border: 1px solid transparent; }",
    ".stop { background: #f2e205; color: #141417; }",
    ".go { background: transparent; color: #f8f6ef; border-color: #3a3a44; }",
    ".hide { background: transparent; color: #f2e205; border-color: #f2e205; }",
    "button:focus-visible { outline: 2px solid #f2e205; outline-offset: 2px; }",
    ".foot { margin-top: 12px; font-size: 12px; color: #8d8a82; }",
    ".note { font-size: 13px; color: #c9c6bc; }",
    ".foot a { color: #f2e205; text-decoration: underline; }",
  ].join("\n");

  function el(doc, tag, cls, text) {
    var e = doc.createElement(tag);
    if (cls) e.setAttribute("class", cls);
    if (text != null) e.textContent = text;
    return e;
  }

  // The warning, in a closed shadow root so the site's styles and scripts can't reach in.
  // onMask is optional. With it, a third button shows. onMask() returns { ok, line }: when ok, the
  // masked paste is on its way and the line is shown for a few seconds; when not, nothing was
  // pasted, the line says why and the warning stays up.
  function show(win, r, onStop, onGo, onMask) {
    var doc = win.document, w = words(r);
    var host = doc.createElement("hexsight-paste-guard");
    // In the top layer, so a site's own modal dialog can't cover it or make it unclickable.
    host.setAttribute("popover", "manual");
    var shadow = host.attachShadow({ mode: "closed" });
    if (typeof win.CSSStyleSheet === "function" && "adoptedStyleSheets" in shadow) {
      // A built sheet, not a style tag, so a site's own rules on inline styles don't block it.
      var sheet = new win.CSSStyleSheet();
      sheet.replaceSync(CSS);
      shadow.adoptedStyleSheets = [sheet];
    } else {
      shadow.appendChild(el(doc, "style", null, CSS));
    }
    var box = el(doc, "div", "wrap");
    box.setAttribute("role", "alertdialog");
    box.setAttribute("aria-labelledby", "hsg-h");
    box.setAttribute("aria-describedby", "hsg-p");
    var top = el(doc, "div", "top");
    var mark = doc.createElementNS ? doc.createElementNS("http://www.w3.org/2000/svg", "svg") : doc.createElement("svg");
    mark.setAttribute("class", "mark");
    mark.setAttribute("viewBox", "0 0 24 24");
    mark.setAttribute("aria-hidden", "true");
    var hex = doc.createElementNS ? doc.createElementNS("http://www.w3.org/2000/svg", "path") : doc.createElement("path");
    hex.setAttribute("d", "M1.6 12 6.8 5.2h10.4l5.2 6.8-5.2 6.8H6.8Z");
    hex.setAttribute("fill", "none"); hex.setAttribute("stroke", "#f2e205"); hex.setAttribute("stroke-width", "1.8"); hex.setAttribute("stroke-linejoin", "round");
    mark.appendChild(hex);
    var h = el(doc, "h2", null, w.head); h.setAttribute("id", "hsg-h");
    top.appendChild(mark); top.appendChild(h);
    var p = el(doc, "p", null, w.body); p.setAttribute("id", "hsg-p");
    var row = el(doc, "div", "row");
    var stop = el(doc, "button", "stop", "Don't paste"); stop.setAttribute("type", "button");
    var go = el(doc, "button", "go", "Paste anyway"); go.setAttribute("type", "button");
    var buttons = [stop, go], hide = null;
    row.appendChild(stop); row.appendChild(go);
    if (onMask) {
      hide = el(doc, "button", "hide", "Paste with it hidden"); hide.setAttribute("type", "button");
      row.appendChild(hide); buttons.push(hide);
    }
    var foot = el(doc, "p", "foot", w.foot);
    box.appendChild(top); box.appendChild(p); box.appendChild(row); box.appendChild(foot);
    shadow.appendChild(box);

    var done = false;
    function close(fn) {
      if (done) return;
      done = true;
      win.removeEventListener("keydown", onKey, true);
      try { if (typeof host.hidePopover === "function") host.hidePopover(); } catch (err) { /* already hidden */ }
      host.remove();
      fn();
    }
    function onKey(e) {
      // If the site took the warning off the page, stop holding the keys.
      if (host.isConnected === false) { close(onStop); return; }
      if (e.key === "Escape") { e.preventDefault(); e.stopImmediatePropagation(); close(onStop); }
      else if (e.key === "Tab") {
        // Keep focus on the buttons while the warning is up.
        e.preventDefault(); e.stopImmediatePropagation();
        var at = buttons.indexOf(shadow.activeElement), n = buttons.length;
        buttons[at < 0 ? 0 : (at + (e.shiftKey ? n - 1 : 1)) % n].focus();
      }
    }
    stop.addEventListener("click", function () { close(onStop); });
    go.addEventListener("click", function () { close(onGo); });
    if (hide) hide.addEventListener("click", function () {
      if (done) return;
      var res = onMask();
      if (!res.ok) {
        // Nothing was pasted. Take the button away so it can't be tried twice, and say why.
        foot.textContent = res.line;
        hide.remove(); buttons.splice(buttons.indexOf(hide), 1);
        stop.focus();
        return;
      }
      // The masked paste is on its way. The warning turns into a short note, then goes away.
      done = true;
      win.removeEventListener("keydown", onKey, true);
      box.setAttribute("role", "status");
      box.removeAttribute && box.removeAttribute("aria-describedby");
      h.textContent = "Pasted with private info hidden.";
      p.remove(); row.remove();
      foot.setAttribute("class", "foot note");
      foot.textContent = res.line + " This add-on keeps no key, so it cannot put values back. To mask and put them back, use ";
      var a = el(doc, "a", null, "the HexSight Paste Guard page");
      a.setAttribute("href", GUARD_PAGE); a.setAttribute("target", "_blank"); a.setAttribute("rel", "noopener noreferrer");
      foot.appendChild(a);
      foot.appendChild(doc.createTextNode ? doc.createTextNode(".") : el(doc, "span", null, "."));
      win.setTimeout(function () {
        try { if (typeof host.hidePopover === "function") host.hidePopover(); } catch (err) { /* already hidden */ }
        host.remove();
      }, NOTE_MS);
    });
    win.addEventListener("keydown", onKey, true);
    (doc.body || doc.documentElement).appendChild(host);
    try { if (typeof host.showPopover === "function") host.showPopover(); } catch (err) { /* stays in the page */ }
    stop.focus();
    return { host: host, stop: stop, go: go, hide: hide, close: function () { close(onStop); } };
  }

  // Where the paste was going, so it can land there if the person says paste anyway.
  function remember(win, target) {
    // Focus goes back to what had it (the editor itself), not to an inner line inside it.
    var active = win.document.activeElement;
    var spot = { target: target, focus: active && active !== win.document.body ? active : target, start: null, end: null, range: null };
    if (target && typeof target.selectionStart === "number") { spot.start = target.selectionStart; spot.end = target.selectionEnd; }
    else if (win.getSelection) {
      var sel = win.getSelection();
      if (sel && sel.rangeCount) spot.range = sel.getRangeAt(0).cloneRange();
    }
    return spot;
  }
  function restore(win, spot) {
    var t = spot.target, f = spot.focus || t;
    if (f && f.focus) f.focus();
    if (spot.start !== null && t.setSelectionRange) t.setSelectionRange(spot.start, spot.end);
    else if (spot.range && win.getSelection) { var sel = win.getSelection(); sel.removeAllRanges(); sel.addRange(spot.range); }
  }
  function isField(t) { return !!t && (t.tagName === "TEXTAREA" || t.tagName === "INPUT"); }

  function install(win) {
    if (win.__hexsightGuard) return;
    win.__hexsightGuard = true;
    var open = null;
    win.addEventListener("paste", function (e) {
      // Only real pastes. The guard's own replay, below, is not one, so it goes straight through.
      if (!e.isTrusted || !e.clipboardData) return;
      // While the warning is up, nothing lands behind it. The first paste's place is kept.
      if (open) { e.preventDefault(); e.stopImmediatePropagation(); return; }
      var target = typeof e.composedPath === "function" ? e.composedPath()[0] || e.target : e.target;
      // Single-line fields are where a site asks for a key on purpose (a connector's secret, an
      // action's API key). The chat boxes are text areas or rich editors.
      if (target && target.tagName === "INPUT") return;
      var text = e.clipboardData.getData("text/plain");
      if (!text || text.length < SHORTEST) return;
      var r = check(text);
      if (!r.n && !r.seedCut) return;
      e.preventDefault();
      e.stopImmediatePropagation();
      // Keep what was pasted, every kind, so a paste anyway gives the site the same thing.
      var kept = [], files = [];
      for (var i = 0; i < e.clipboardData.types.length; i++) {
        var type = e.clipboardData.types[i];
        if (type === "Files") continue;
        kept.push([type, e.clipboardData.getData(type)]);
      }
      if (e.clipboardData.files) for (var j = 0; j < e.clipboardData.files.length; j++) files.push(e.clipboardData.files[j]);
      var spot = remember(win, target);
      // Puts text where the paste was going. One tick later, so the editor has seen its cursor come
      // back before the paste arrives. Rich editors read the paste event themselves, so they get a
      // replayed one; anything else gets the text typed in.
      function land(plain, parts, extra) {
        open = null;
        restore(win, spot);
        win.setTimeout(function () {
          var t = spot.target, handled = false;
          if (!isField(t) && typeof win.DataTransfer === "function" && typeof win.ClipboardEvent === "function") {
            var dt = new win.DataTransfer();
            parts.forEach(function (k) { dt.setData(k[0], k[1]); });
            extra.forEach(function (f) { try { dt.items.add(f); } catch (err) { /* skip */ } });
            var replay = new win.ClipboardEvent("paste", { clipboardData: dt, bubbles: true, cancelable: true, composed: true });
            t.dispatchEvent(replay);
            handled = replay.defaultPrevented;
          }
          if (!handled) win.document.execCommand("insertText", false, plain);
        }, 0);
      }
      // Only offered when something firm was found, and only when the mask engine is on the page.
      var M = win.HexSightMask, onMask = null;
      if (r.n && M && typeof M.mask === "function") onMask = function () {
        var m = M.mask(text);  // the whole paste, not just the find that set off the warning
        // The key is dropped here. If anything private is still in the result, paste nothing.
        if (check(m.text).n) return { ok: false, line: "HexSight could not hide everything in this paste, so it did not paste it. Pick Paste anyway or Don't paste." };
        land(m.text, [["text/plain", m.text]], []);  // plain text only: no formatting, no files
        return { ok: true, line: m.line };
      };
      open = show(win, r, function () { open = null; restore(win, spot); }, function () {
        land(text, kept, files);
      }, onMask);
    }, true);
  }

  return { check: check, words: words, install: install, show: show, CSS: CSS, MAX_READ: MAX_READ, MOST: MOST };
});
