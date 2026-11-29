/*
 * HexSight mask and restore: swap private details in a text for placeholders like [Email 1]
 * before it goes to an AI, and swap them back in the answer.
 *
 * Same shape as detect.js: UMD and pure (no DOM, no Node APIs, no network, no storage). In Node
 * it is required; in a browser it is window.HexSightMask (load detect-bip39.js, detect-keys.js
 * and detect.js first).
 *
 *   mask(text, { names: [] })  -> { text, key, counts, cut, left, line }
 *   restore(text, key)         -> { text, found, total, missing, line }
 *
 * key is a plain list of [placeholder, real value]. The caller keeps it in a variable and
 * nowhere else. Keys, wallet words, card numbers and Social Security numbers are masked but are
 * never put in the key: putting them back into an answer would help no one.
 *
 * It only spots things with a shape (keys, cards, emails, phones, US street addresses) plus
 * names the person lists or that follow words like "my name is". It never says it caught
 * everything.
 */
(function (root, factory) {
  if (typeof module === "object" && module.exports) module.exports = factory(require("./detect.js"));
  else root.HexSightMask = factory(root.HexSightDetect);
})(typeof self !== "undefined" ? self : this, function (D) {
  "use strict";
  if (!D || !D.detect) throw new Error("HexSight mask: load detect.js before mask.js");

  // Same cap as the paste guard. Text past it is left out of the result, never passed along.
  var MAX_READ = 2000000;
  var MAX_NAMES = 100, MAX_NAME_LEN = 60;

  // What each kind is called inside the brackets, and how a count of it reads in the result line.
  var LABELS = {
    key: { tag: "Key", one: "key", many: "keys", hidden: true },
    words: { tag: "Wallet words", one: "set of wallet words", many: "sets of wallet words", hidden: true },
    card: { tag: "Card", one: "card number", many: "card numbers", hidden: true },
    ssn: { tag: "SSN", one: "Social Security number", many: "Social Security numbers", hidden: true },
    email: { tag: "Email", one: "email", many: "emails" },
    phone: { tag: "Phone", one: "phone number", many: "phone numbers" },
    address: { tag: "Address", one: "address", many: "addresses" },
    name: { tag: "Name", one: "name", many: "names" },
  };
  var ORDER = ["key", "words", "card", "ssn", "email", "phone", "address", "name"];
  var FROM_DETECT = { "api-key": "key", "seed-phrase": "words", "wallet-keypair": "key", "wallet-key": "key", card: "card", ssn: "ssn" };

  // ---- card numbers that look like order or tracking IDs (the idea from the paste guard) ----
  var ID_WORDS = "order|orders|tracking|track|invoice|ref|reference|confirmation|ticket|serial|sku|transaction|txn|shipment|parcel|package|receipt|barcode|upc|isbn|record|batch|account|acct|id";
  var ID_BEFORE = new RegExp("(?:[:=,\\t\"'`\\[({<>|]\\s*|\\b(?:" + ID_WORDS + ")\\b[^\\n\\d]{0,12}|_id\\W{0,6})$", "i");
  // A phone number right after an ID word is an ID, not a phone (no colon or bracket rule here:
  // "Phone: 415 555 1212" is a phone).
  var ID_WORD_BEFORE = new RegExp("\\b(?:" + ID_WORDS + ")\\b[^\\n\\d]{0,12}$", "i");
  var ID_HEADER = new RegExp("\\b(?:" + ID_WORDS + ")\\b|_id\\b", "i");
  var BARE_NUMBER_LINE = /^[ \t]*[\d -]+[ \t]*$/;
  function lineOf(piece, start, end) {
    var lo = Math.max(0, start - 300), seg = piece.slice(lo, end + 300);
    var a = seg.lastIndexOf("\n", start - lo - 1) + 1, b = seg.indexOf("\n", end - lo);
    return [lo + a, b < 0 ? lo + seg.length : lo + b];
  }
  function underIdHeader(piece, start, end) {
    var ln = lineOf(piece, start, end), cur = ln[0];
    if (!BARE_NUMBER_LINE.test(piece.slice(cur, ln[1]))) return false;
    for (var steps = 0; steps < 400 && cur > 0; steps++) {
      var pb = cur - 1, pl = lineOf(piece, pb, pb), line = piece.slice(pl[0], pb);
      if (line.length > 300) return false;
      if (!BARE_NUMBER_LINE.test(line)) return line.length < 80 && ID_HEADER.test(line);
      cur = pl[0];
    }
    return false;
  }
  // True when this find is something the person would want hidden.
  function firm(f, text) {
    if (f.tier === "possible" || f.test) return false;
    if (f.kind === "card" && f.tier !== "strong" && !/[ -]/.test(text.slice(f.start, f.end))) {
      if (ID_BEFORE.test(text.slice(Math.max(0, f.start - 40), f.start))) return false;
      if (/^[,\t"'`\])}>|;]/.test(text.slice(f.end, f.end + 1))) return false;
      var ln = lineOf(text, f.start, f.end);
      if (text.slice(ln[0], ln[1]).indexOf("\t") >= 0) return false;
      if (underIdHeader(text, f.start, f.end)) return false;
    }
    return true;
  }

  // ---- emails: found by walking to each @, so a long run of letters never slows the scan ----
  var LOCAL_CH = /[\w.+-]/, DOMAIN = /[\w-]{1,63}(?:\.[\w-]{1,63}){1,4}/y;
  function emailSpans(text, out) {
    var at = text.indexOf("@");
    while (at >= 0) {
      var a = at;
      while (a > 0 && at - a < 64 && LOCAL_CH.test(text.charAt(a - 1))) a--;
      while (a < at && /[.+-]/.test(text.charAt(a))) a++; // a name never starts with a dot or dash
      if (a < at) {
        DOMAIN.lastIndex = at + 1;
        var m = DOMAIN.exec(text);
        if (m) out.push({ start: a, end: at + 1 + m[0].length, kind: "email" });
      }
      at = text.indexOf("@", at + 1);
    }
  }

  // ---- US street addresses: 123 Main St, 42 Oak Park Avenue, Apt 4B ----
  var STREET = /\b\d{1,6}[ \t]{1,3}(?:[A-Z][A-Za-z.'’-]{0,20}[ \t]{1,3}){1,4}(?:Street|St|Avenue|Ave|Road|Rd|Boulevard|Blvd|Drive|Dr|Lane|Ln|Court|Ct|Way|Place|Pl)\b\.?(?:,?[ \t]{1,3}(?:Apt|Unit|Suite|Ste)\.?[ \t]{0,2}#?[ \t]{0,2}[\w-]{1,6}|,?[ \t]{0,2}#[ \t]{0,2}[\w-]{1,6})?/g;
  function addressSpans(text, out) {
    STREET.lastIndex = 0;
    var m;
    while ((m = STREET.exec(text))) {
      var end = m.index + m[0].length;
      if (m[0].charAt(m[0].length - 1) === ".") end--; // the full stop after St. stays outside, so it can end a sentence
      out.push({ start: m.index, end: end, kind: "address" });
    }
  }

  // ---- phone numbers ----
  var PHONE = /\+?\(?\d[  .()\-\d]{7,22}\d/g;
  var DATEISH = /^(?:\d{4}[-. \/]\d{1,2}[-. \/]\d{1,2}|\d{1,2}[-.\/]\d{1,2}[-.\/]\d{2,4})(?!\d)/;
  var IPISH = /^\d{1,3}(?:\.\d{1,3}){3}(?!\d)/;
  function phoneSpans(text, out) {
    PHONE.lastIndex = 0;
    var m;
    while ((m = PHONE.exec(text))) {
      var s = m.index, v = m[0], e = s + v.length;
      var digits = v.replace(/\D/g, "").length;
      if (digits < 10 || digits > 15) continue;
      // Real numbers come in a few groups of digits. A long run of single digits is a list, not a phone.
      var groups = v.split(/\D+/).filter(Boolean);
      if (groups.length > 6 || groups.filter(function (x) { return x.length === 1; }).length > 2) continue;
      if (!/[  .()\-]/.test(v) && v.charAt(0) !== "+") continue; // a bare run of digits is not a phone
      var before = s > 0 ? text.charAt(s - 1) : "", after = e < text.length ? text.charAt(e) : "";
      if (/[A-Za-z0-9_.\/@#-]/.test(before) || /[A-Za-z0-9_@]/.test(after)) continue;
      if (v.charAt(0) !== "+" && (DATEISH.test(v) || IPISH.test(v))) continue;
      if (ID_WORD_BEFORE.test(text.slice(Math.max(0, s - 30), s))) continue;
      out.push({ start: s, end: e, kind: "phone" });
    }
  }

  // ---- names ----
  // Words that follow "I'm" or "Hi" without being a name, and chat helpers a person greets.
  var NOT_NAMES = "Sorry,Not,Just,Sure,Here,There,Happy,Glad,Very,Also,Still,Now,Going,Trying,Looking,Writing,Working,Using,Having,Getting,Thinking,Wondering,Afraid,Sad,Fine,Good,Great,Ready,Back,Done,New,Curious,Interested,Planning,Wanting,Hoping,Excited,Confused,Stuck,Lost,Unsure,Currently,Really,Only,Actually,Please,Thanks,Thank,Everyone,All,Team,Again,Folks,Guys,Claude,ChatGPT,GPT,Gemini,Perplexity,Copilot,Assistant,Chat,Bot,Sir,Madam,Hiring,Customer,Support,Anyone,Somebody,Someone,Yes,No,Ok,Okay,Hello,Hey,Dear,Doctor,Professor,Mr,Mrs,Ms,Mx,Miss,Dr".toLowerCase().split(",");
  var NOT = Object.create(null);
  for (var ni = 0; ni < NOT_NAMES.length; ni++) NOT[NOT_NAMES[ni]] = 1;
  var CUE = /(?:\b[Mm]y name is|\bI am|\bI['’]m|\bDear|\bHi|\bMrs?\.?|\bMs\.?|\bDr\.?)[ \t]{1,3}((?:[A-Z][A-Za-z'’-]{1,20})(?:[ \t]{1,3}[A-Z][A-Za-z'’-]{1,20}){0,2})/g;
  function cueNameSpans(text, out) {
    CUE.lastIndex = 0;
    var m;
    while ((m = CUE.exec(text))) {
      var base = m.index + m[0].length - m[1].length, word = /\S+/g, w, end = -1, first = true;
      // Keep the words up to the last one that could be a name; a skipped word at the end is dropped.
      while ((w = word.exec(m[1]))) {
        var low = w[0].toLowerCase();
        if (first && NOT[low]) { end = -1; CUE.lastIndex = base; break; } // read on from this word: "Dear Ms. Lee"
        first = false;
        if (!NOT[low]) end = base + w.index + w[0].length;
      }
      if (end > base) out.push({ start: base, end: end, kind: "name" });
    }
  }
  function esc(s) { return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"); }
  function cleanNames(names) {
    var seen = Object.create(null), list = [];
    var src = Array.isArray(names) ? names : [];
    for (var i = 0; i < src.length && list.length < MAX_NAMES; i++) {
      var n = String(src[i] == null ? "" : src[i]).replace(/\s+/g, " ").trim();
      if (n.length < 2 || n.length > MAX_NAME_LEN || seen[n.toLowerCase()]) continue;
      seen[n.toLowerCase()] = 1;
      list.push(n);
    }
    return list;
  }
  function listedNameSpans(text, names, out) {
    if (!names.length) return;
    var parts = names.slice().sort(function (a, b) { return b.length - a.length; })
      .map(function (n) { return n.split(" ").map(esc).join("\\s{1,3}"); });
    var re;
    try { re = new RegExp("(^|[^\\p{L}\\p{N}_])(" + parts.join("|") + ")(?![\\p{L}\\p{N}_])", "giu"); }
    catch (e) { return; }
    var m;
    while ((m = re.exec(text))) {
      var s = m.index + m[1].length;
      out.push({ start: s, end: s + m[2].length, kind: "name" });
      if (m[0].length === 0) re.lastIndex++;
    }
  }

  // ---- put it together ----
  function plural(kind, n) { return n + " " + (n === 1 ? LABELS[kind].one : LABELS[kind].many); }
  function joinWords(list) { return list.length < 2 ? list.join("") : list.slice(0, -1).join(", ") + " and " + list[list.length - 1]; }

  // The one line shown after masking. It never says everything private was caught.
  function summary(counts, cut) {
    var parts = [], hidden = false, k;
    for (var i = 0; i < ORDER.length; i++) {
      k = ORDER[i];
      if (counts[k]) { parts.push(plural(k, counts[k])); if (LABELS[k].hidden) hidden = true; }
    }
    var line;
    if (!parts.length) {
      line = "Nothing with a set shape was found. Names, addresses in other formats and private details in plain sentences are not caught. Read it before you send.";
    } else {
      line = "Masked " + joinWords(parts) + ". Names are only caught when you list them or they follow words like 'my name is'. Read it once before you send.";
      if (hidden) line += " Keys, wallet words, card numbers and Social Security numbers are hidden for good. They are not in the key, so they will not be put back.";
    }
    if (cut) line += " Only the first " + MAX_READ.toLocaleString("en-US") + " characters were read. The rest is left out of the result, so paste it in a smaller piece.";
    return line;
  }

  function mask(text, opts) {
    opts = opts || {};
    text = String(text == null ? "" : text);
    var cut = text.length > MAX_READ, left = cut ? text.length - MAX_READ : 0;
    if (cut) text = text.slice(0, MAX_READ);
    // used[i] is 1 when that character is already part of a span, so a weaker find never
    // cuts into a stronger one (a phone inside a card number, a name inside an email).
    var used = new Uint8Array(text.length), spans = [];
    function take(s) {
      if (s.end <= s.start) return;
      for (var p = s.start; p < s.end; p++) if (used[p]) return;
      used.fill(1, s.start, s.end);
      spans.push(s);
    }
    var finds = text.length >= 9 ? D.detect(text, { profile: "guard" }) : [];
    for (var i = 0; i < finds.length; i++) {
      var f = finds[i], kind = FROM_DETECT[f.kind];
      if (kind && firm(f, text)) take({ start: f.start, end: f.end, kind: kind });
    }
    // Strongest first: emails, then addresses, listed names, names after cue words, phones.
    var groups = [emailSpans, addressSpans, function (t, o) { listedNameSpans(t, cleanNames(opts.names), o); }, cueNameSpans, phoneSpans];
    for (var g = 0; g < groups.length; g++) {
      var found = [];
      groups[g](text, found);
      for (var j = 0; j < found.length; j++) take(found[j]);
    }
    spans.sort(function (a, b) { return a.start - b.start; });

    // Number the placeholders in the order they appear. The same exact value gets the same one.
    var counts = {}, numbers = {}, byValue = {}, key = [], out = [], at = 0;
    for (var q = 0; q < spans.length; q++) {
      var sp = spans[q], value = text.slice(sp.start, sp.end), id = sp.kind + "\u0000" + value, ph = byValue[id];
      if (!ph) {
        numbers[sp.kind] = (numbers[sp.kind] || 0) + 1;
        ph = byValue[id] = "[" + LABELS[sp.kind].tag + " " + numbers[sp.kind] + "]";
        if (!LABELS[sp.kind].hidden) key.push([ph, value]);
      }
      counts[sp.kind] = (counts[sp.kind] || 0) + 1;
      out.push(text.slice(at, sp.start), ph);
      at = sp.end;
    }
    out.push(text.slice(at));
    return { text: out.join(""), key: key, counts: counts, cut: cut, left: left, line: summary(counts, cut) };
  }

  // ---- restore ----
  var BRACKET = /\[[ \t]{0,3}[A-Za-z]{2,12}(?:[ \t]{1,3}[A-Za-z]{2,12})?[ \t]{0,3}\d{1,4}[ \t]{0,3}\]/g;
  function norm(p) { return p.replace(/[\s\[\]]/g, "").toLowerCase(); }

  function restore(text, key) {
    text = String(text == null ? "" : text);
    var list = Array.isArray(key) ? key : [], map = Object.create(null), total = 0, used = Object.create(null), i;
    for (i = 0; i < list.length; i++) {
      if (!list[i] || typeof list[i][0] !== "string" || typeof list[i][1] !== "string") continue;
      var id = norm(list[i][0]);
      if (map[id] === undefined) total++;
      map[id] = list[i][1];
    }
    var cut = text.length > MAX_READ;
    if (cut) text = text.slice(0, MAX_READ);
    var res = text.replace(BRACKET, function (m) {
      var id = norm(m);
      if (map[id] === undefined) return m;
      used[id] = 1;
      return map[id];
    });
    var missing = [], found = 0, listed = Object.create(null);
    for (i = 0; i < list.length; i++) {
      if (!list[i] || typeof list[i][0] !== "string" || typeof list[i][1] !== "string") continue;
      var n = norm(list[i][0]);
      if (listed[n]) continue;
      listed[n] = 1;
      if (used[n]) found++; else missing.push(list[i][0]);
    }
    var line;
    if (!total) line = "There was nothing to put back. Mask some text first.";
    else {
      line = "Put back " + found + " of " + total + ".";
      if (missing.length) line += " The AI did not use " + joinWords(missing) + " in its answer.";
    }
    if (cut) line += " Only the first " + MAX_READ.toLocaleString("en-US") + " characters were read.";
    return { text: res, found: found, total: total, missing: missing, line: line };
  }

  return { mask: mask, restore: restore, summary: summary, MAX_READ: MAX_READ, LABELS: LABELS };
});
