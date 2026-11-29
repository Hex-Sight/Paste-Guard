/*
 * HexSight detectors for private things people paste or type: API keys and tokens, wallet seed
 * phrases, wallet key files, card numbers and US Social Security numbers.
 *
 * One library for every HexSight tool: the command line tool, the website's private pages and
 * the paste guard. UMD and pure: no DOM, no Node APIs, no network. In Node it is required; in a
 * browser it is window.HexSightDetect (load detect-bip39.js and detect-keys.js first).
 *
 * A finding is { kind, tier, start, end, words?, test?, service? }. It never carries the matched text.
 * Callers that need the text (only the command line tool, to mask it) slice it themselves.
 *
 * Tiers:
 *   strong    a fixed shape or a checksum, plus context where the shape alone is common
 *   likely    the shape fits, but nothing nearby says what it is
 *   possible  only the words around it point to it; worth a look, never a headline
 */
(function (root, factory) {
  if (typeof module === "object" && module.exports) module.exports = factory(require("./detect-bip39.js"), require("./detect-keys.js"));
  else root.HexSightDetect = factory(root.HexSightBip39, root.HexSightKeys);
})(typeof self !== "undefined" ? self : this, function (WORDS, KEYS) {
  "use strict";

  // SHA-256 lives in detect-keys.js (the key checksums need it too), so both files share one copy.
  function sha256(bytes) {
    if (!KEYS || !KEYS.sha256) throw new Error("HexSight detect: load detect-keys.js before detect.js");
    return KEYS.sha256(bytes);
  }

  // ---- seed phrases (BIP39) ----
  if (!WORDS || WORDS.length !== 2048) throw new Error("HexSight detect: load detect-bip39.js before detect.js");
  if (!KEYS || !KEYS.SECRET_PATTERNS || !KEYS.sha256) throw new Error("HexSight detect: load detect-keys.js before detect.js");
  var INDEX = Object.create(null);
  for (var wi = 0; wi < WORDS.length; wi++) INDEX[WORDS[wi]] = wi;
  var LENGTHS = [24, 21, 18, 15, 12];

  // True when these word positions (0 to 2047) end in the right checksum bits.
  function bip39Valid(idx) {
    var n = idx.length;
    if (LENGTHS.indexOf(n) < 0) return false;
    var bits = n * 11, csBits = bits / 33, entBits = bits - csBits, ent = new Uint8Array(entBits / 8);
    var bit = function (k) { return (idx[Math.floor(k / 11)] >> (10 - (k % 11))) & 1; };
    for (var k = 0; k < entBits; k++) if (bit(k)) ent[k >> 3] |= 0x80 >> (k & 7);
    var hash = sha256(ent);
    for (k = 0; k < csBits; k++) if (bit(entBits + k) !== ((hash[k >> 3] >> (7 - (k & 7))) & 1)) return false;
    return true;
  }

  // Phrases printed in docs and test kits. Real wallets never use them, so they are labeled test.
  var TEST_PHRASES = [
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art",
    "legal winner thank year wave sausage worth useful legal winner thank yellow",
    "letter advice cage absurd amount doctor acoustic avoid letter advice cage above",
    "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong",
    "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo vote",
    "test test test test test test test test test test test junk",
    "candy maple cake sugar pudding cream honey rich smooth crumble sweet treat",
    "myth like bonus scare over problem client lizard pioneer submit female collect"];
  var SEED_WORDS = /\b(seed|recovery|mnemonic|secret (recovery )?phrase|backup phrase|1[25] words|2[14] words|18 words|twelve words|wallet words|passphrase)\b/i;
  // Words may sit apart by spaces, commas, quotes, brackets, bullets, line breaks and list
  // numbering like "1." or "10)", and | _ or / between words. A bare number is not a gap here, so code like
  // "case 2:return" breaks the run (the numbered pass below reads bare numbers that count up from 1).
  var GAP = /^(?:[\s,;"'`\[\]\-_\u2022*#|\/]|\d{1,2}[.):]|[.(])+$/;
  var LONGEST_RUN = 32; // longer runs of list words are word lists or prose, not a phrase

  function plainSeedFindings(text) {
    var out = [], re = /[a-zA-Z]+/g, toks = [], m;
    while ((m = re.exec(text))) toks.push({ w: m[0].toLowerCase(), s: m.index, e: m.index + m[0].length });
    var known = function (k) { return k < toks.length && INDEX[toks[k].w] != null; };
    var joined = function (k) { return GAP.test(text.slice(toks[k - 1].e, toks[k].s)); };
    var i = 0;
    while (i < toks.length) {
      if (!known(i)) { i++; continue; }
      // One mistyped word ("abandn") may sit inside a run; it can never pass the checksum,
      // so it only matters for the "likely" case near seed words.
      var j = i + 1, typo = -1;
      while (j < toks.length && joined(j)) {
        if (known(j)) { j++; continue; }
        if (typo < 0 && toks[j].w.length >= 3 && toks[j].w.length <= 8 && known(j + 1) && joined(j + 1)) { typo = j; j++; continue; }
        break;
      }
      var run = toks.slice(i, j);
      if (typo >= 0) run[typo - i] = { w: toks[typo].w, s: toks[typo].s, e: toks[typo].e, typo: true };
      if (run.length >= 12 && run.length <= LONGEST_RUN) scanRun(text, run, out);
      i = j;
    }
    return out;
  }
  // ---- numbered layouts ----
  // Wallet apps and password managers print a phrase as a numbered grid: "1. word 2. word" on one
  // line or many, "1) word", "#1 word", "word1: abandon" or "w1=abandon", split by | or /, and in two
  // or three columns (read across, the numbers jump: 1, 7, 2, 8 ...). A bare number is not a gap in
  // the plain scan above, so this pass reads number and word as a pair instead. A run of pairs is a
  // phrase only when its numbers are exactly 1 to N, and the words are put in number order before the
  // checksum is tried, so a column grid reads the way the wallet meant it.
  // The number comes first: a label (word or w, then a space or _) and "#" are allowed in front, and
  // ". ) : = ] | - _", quotes and line breaks after, so "Word #1: abandon", {"word1":"abandon"} and
  // a number and word on separate lines all read as pairs.
  var PAIR = /(^|[^A-Za-z0-9])(?:[Ww](?:[Oo][Rr][Dd])?[ _]?)?#?(\d{1,2})[ \t\r\n"'|.):=\]\-_]*([A-Za-z]+)/g;
  var PAIR_GAP = /^[\s,;|\/"'`\[\]()*\u2022\-_]*$/;
  // No wallet prints a 25th word, so a chain with a number above 24 is a long numbered list, not a phrase.
  var MOST_WORDS = 24;
  function numberedFindings(text) {
    var out = [];
    if (text.length < 40) return out;
    var re = new RegExp(PAIR.source, "g"), m, chain = [], last = null, tooBig = false;
    var flush = function () { if (chain.length >= 12 && !tooBig) numberedChain(text, chain, out); chain = []; tooBig = false; };
    while ((m = re.exec(text))) {
      var end = m.index + m[0].length, ws = end - m[3].length, word = m[3].toLowerCase();
      if (INDEX[word] == null) { flush(); last = null; continue; }
      var pairStart = m.index + m[1].length, pair = { n: +m[2], w: word, s: ws, e: end };
      if (last && !PAIR_GAP.test(text.slice(last.e, pairStart))) flush();
      if (pair.n > MOST_WORDS) tooBig = true;
      chain.push(pair); last = pair;
    }
    flush();
    return out;
  }
  function numberedChain(text, chain, out) {
    // taken[i] is 1 when chain slot i is already part of a find, so a new window is checked
    // against its own n slots only, not against every find so far.
    var taken = new Uint8Array(chain.length);
    for (var li = 0; li < LENGTHS.length; li++) {
      var n = LENGTHS[li];
      for (var s = 0; s + n <= chain.length; s++) {
        var clash = false, k;
        for (k = 0; k < n; k++) if (taken[s + k]) { clash = true; break; }
        if (clash) continue;
        var byNum = new Array(n), ok = true;
        for (k = 0; k < n && ok; k++) {
          var q = chain[s + k];
          if (q.n < 1 || q.n > n || byNum[q.n - 1]) ok = false; else byNum[q.n - 1] = q.w;
        }
        if (!ok) continue;
        var a0 = chain[s].s, b0 = chain[s + n - 1].e;
        var f = phraseFinding(text, byNum, a0, b0, n >= 18 && n === chain.length);
        if (!f) continue;
        out.push(f);
        for (k = 0; k < n; k++) taken[s + k] = 1;
      }
    }
  }
  // The finding for these words in phrase order, or null when they do not read as a phrase.
  function phraseFinding(text, words, a0, b0, fillsRun) {
    var n = words.length, isTest = TEST_PHRASES.indexOf(words.join(" ")) >= 0;
    if (!isTest && (repeats(words) > (n >= 18 ? 3 : 2) || sorted(words))) return null;
    if (!bip39Valid(words.map(function (x) { return INDEX[x]; }))) return null;
    var f = { kind: "seed-phrase", tier: nearSeedWords(text, a0, b0) || fillsRun ? "strong" : "likely", start: a0, end: b0, words: n };
    if (isTest) { f.tier = "possible"; f.test = true; }
    return f;
  }
  // The numbered pass goes first. A plain find that overlaps one of its finds is the same phrase
  // (or the same words in the wrong order, which the plain scan can only call "likely"), so it is dropped.
  // A scan reports at most MAX_SEEDS phrases (a file full of test words could hold thousands). When
  // more were found, the best ones are kept (strong first, then likely, then test and possible, so
  // a real phrase is never pushed out by sample ones) and shown in place order. The list carries
  // cut (strong and likely finds left out) and cutStrong (strong ones left out). Left-out sample
  // phrases are not counted: they are not something a person needs to look for.
  var MAX_SEEDS = 50;
  function seedFindings(text) {
    var numbered = numberedFindings(text), plain = plainSeedFindings(text), all = plain;
    if (numbered.length) {
      all = numbered.concat(plain.filter(function (f) {
        for (var i = 0; i < numbered.length; i++) if (f.start < numbered[i].end && f.end > numbered[i].start) return false;
        return true;
      }));
    }
    if (all.length <= MAX_SEEDS) return all;
    var rank = function (f) { return f.test || f.tier === "possible" ? 2 : f.tier === "likely" ? 1 : 0; };
    var byPlace = function (a, b) { return a.start - b.start || b.end - a.end; };
    all.sort(function (a, b) { return rank(a) - rank(b) || byPlace(a, b); });
    var dropped = all.slice(MAX_SEEDS), kept = all.slice(0, MAX_SEEDS).sort(byPlace), strong = 0, likely = 0;
    for (var d = 0; d < dropped.length; d++) { var rk = rank(dropped[d]); if (rk === 0) strong++; else if (rk === 1) likely++; }
    if (strong + likely) { kept.cut = strong + likely; kept.cutStrong = strong; }
    return kept;
  }
  function sorted(words) { for (var i = 1; i < words.length; i++) if (words[i] <= words[i - 1]) return false; return true; }
  function repeats(words) { // the most times any one word appears
    var cnt = {}, worst = 0;
    for (var i = 0; i < words.length; i++) { cnt[words[i]] = (cnt[words[i]] || 0) + 1; if (cnt[words[i]] > worst) worst = cnt[words[i]]; }
    return worst;
  }
  function nearSeedWords(text, a, b) { return SEED_WORDS.test(text.slice(Math.max(0, a - 120), Math.min(text.length, b + 60))); }
  function scanRun(text, run, out) {
    var used = [];
    // Longest first, so a real 24-word phrase is not cut short by a lucky 12-word window inside it.
    for (var li = 0; li < LENGTHS.length; li++) {
      var n = LENGTHS[li];
      for (var s = 0; s + n <= run.length; s++) {
        var clash = false;
        for (var u = 0; u < used.length; u++) if (s < used[u][1] && s + n > used[u][0]) clash = true;
        if (clash) continue;
        var part = run.slice(s, s + n);
        if (part.some(function (t) { return t.typo; })) continue;
        var words = part.map(function (t) { return t.w; }), phraseText = words.join(" ");
        var isTest = TEST_PHRASES.indexOf(phraseText) >= 0;
        // Real phrases rarely repeat a word (three times in about 1 of 2,000 24-word phrases,
        // four times almost never); code like "case 2:return 2;case 4:return 4" repeats a lot.
        if (!isTest && (repeats(words) > (n >= 18 ? 3 : 2) || sorted(words))) continue;
        if (!bip39Valid(words.map(function (x) { return INDEX[x]; }))) continue;
        // A 12-word checksum is only 4 bits (1 in 16 random runs pass) and 18 words carry 6.
        // Without seed words nearby, only 18 words and up that fill the whole run count as strong.
        var a0 = part[0].s, b0 = part[n - 1].e;
        var strong = nearSeedWords(text, a0, b0) || (n >= 18 && n === run.length);
        var f = { kind: "seed-phrase", tier: strong ? "strong" : "likely", start: a0, end: b0, words: n };
        if (isTest) { f.tier = "possible"; f.test = true; }
        out.push(f);
        used.push([s, s + n]);
      }
    }
    // A phrase of the right length near seed words, with one word mistyped, still counts as likely.
    if (!used.length && LENGTHS.indexOf(run.length) >= 0) {
      var all = run.map(function (t) { return t.w; });
      var a = run[0].s, b = run[run.length - 1].e;
      if (!sorted(all) && repeats(all) <= 2 && nearSeedWords(text, a, b)) out.push({ kind: "seed-phrase", tier: "likely", start: a, end: b, words: run.length });
    }
  }

  // ---- wallet key files and raw wallet keys ----
  // Words that name a key make a 64-number list strong. Wallet and chain names alone do not,
  // because Solana code is full of 64-byte signatures and test vectors.
  var KEY_WORDS = /(private[ _-]?key|priv[ _-]?key|secret[ _-]?key|secretkey|keypair|key ?pair|wallet[ _-]?key|exported? key)/i;
  // Words right before a raw key that say what it is: "private key", "my metamask key", "phantom pk",
  // "deployer key", "signer secret". A wallet or app name alone is not enough.
  var RAW_LABEL = /(private[ _-]?key|priv[ _-]?key|secret[ _-]?key|wallet[ _-]?key|exported? key|key ?pair|(metamask|phantom|solflare|backpack|rabby|trust ?wallet|ledger|wallet|signer|deployer|burner|dev)['\u2019]?s?[ _-]*(private[ _-]?)?(key|pk|secret))/i;
  // A setting name that holds a key: PRIVATE_KEY=, DEPLOYER_PK:, WALLET=, SIGNER_SECRET=.
  var KEY_NAME = /\b([A-Za-z0-9_]*(PRIVATE_?KEY|PRIV_?KEY|SECRET_?KEY|WALLET|SIGNER|DEPLOYER|KEYPAIR|(^|_)PK(_|$))[A-Za-z0-9_]*)\s*[:=]\s*["'`]?\s*$/i;
  // Names and words that mean a hash, address or signature, not a key.
  var NOT_KEY = /(hash|tx|txn|transaction|signature|(^|_)sig(_|$)|txid|block|root|commit|sha|salt|address|addr|pub|public|id\b)/i;
  // Well-known test keys (Hardhat and Anvil accounts 0 to 2): public, so never a real leak.
  var TEST_HEX = ["ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80",
    "59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d",
    "5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a"];
  // A Solana keypair file is a list of exactly 64 numbers from 0 to 255.
  var BYTE_LIST = /\[\s*(?:\d{1,3}\s*,\s*){63}\d{1,3}\s*\]/g;
  function keyFindings(text) {
    var out = [], m;
    BYTE_LIST.lastIndex = 0;
    while ((m = BYTE_LIST.exec(text))) {
      var nums = m[0].replace(/[\[\]\s]/g, "").split(",");
      if (nums.some(function (x) { return +x > 255; })) continue;
      if (nums.every(function (x) { return x === nums[0]; })) continue; // all zeros and similar fillers
      if (nums.every(function (x, k) { return +x === k || +x === k + 1; })) continue; // 0 to 63 and similar counting lists
      var whole = text.trim() === m[0];
      var near = KEY_WORDS.test(text.slice(Math.max(0, m.index - 120), m.index));
      // A list whose second half is the public key of its first half is a key, whatever is around it.
      var proven = !whole && !near && KEYS.solanaKeyFits && KEYS.solanaKeyFits(nums.map(Number));
      out.push({ kind: "wallet-keypair", tier: whole || near || proven ? "strong" : "likely", start: m.index, end: m.index + m[0].length });
    }
    // A bare 64-character hex string or 87 to 88 character base58 string is also the shape of a
    // transaction, hash or signature. It counts when:
    //   - it is a Solana key by math (strong, wherever it sits),
    //   - a setting name holds it, like PRIVATE_KEY= or DEPLOYER_PK= (strong),
    //   - words right before name a key, like "my metamask key is" (likely),
    //   - or it is the whole message on its own, how people paste an exported key (likely).
    var RAW = /\b(?:0x)?[0-9a-fA-F]{64}\b|\b[1-9A-HJ-NP-Za-km-z]{87,88}\b/g;
    // The math takes a few milliseconds, so a text full of signatures (a long trade log) runs it
    // on the first MATH_MAX strings only. The rest still count after key names and key words.
    var maths = 0, MATH_MAX = 100;
    while ((m = RAW.exec(text))) {
      var s = m[0], hex = s.length <= 66, body = hex ? s.replace(/^0x/, "").toLowerCase() : s;
      if (/^(.)\1+$/.test(body) || /^(0123456789abcdef)+$/.test(body)) continue; // fillers
      if (!hex && KEYS.solanaKeyText && maths++ < MATH_MAX && KEYS.solanaKeyText(s)) {
        out.push({ kind: "wallet-key", tier: "strong", start: m.index, end: m.index + s.length });
        continue;
      }
      var line = text.slice(Math.max(0, text.lastIndexOf("\n", m.index - 1) + 1, m.index - 80), m.index);
      var named = KEY_NAME.exec(line), before = text.slice(Math.max(0, m.index - 60), m.index);
      var tier = null;
      if (named && !NOT_KEY.test(named[1].replace(/(PRIVATE_?KEY|PRIV_?KEY|SECRET_?KEY)/i, ""))) tier = "strong";
      else if (RAW_LABEL.test(before) && !NOT_KEY.test(before.slice(-14))) tier = "likely";
      else if (text.trim() === s && hex) tier = "likely"; // base58 alone that fails the math is a signature
      if (!tier) continue;
      var f = { kind: "wallet-key", tier: tier, start: m.index, end: m.index + s.length };
      if (hex && TEST_HEX.indexOf(body) >= 0) { f.tier = "possible"; f.test = true; }
      out.push(f);
    }
    return out;
  }

  // ---- card numbers ----
  function luhn(digits) {
    var sum = 0, dbl = false;
    for (var i = digits.length - 1; i >= 0; i--) {
      var d = digits.charCodeAt(i) - 48;
      if (dbl) { d *= 2; if (d > 9) d -= 9; }
      sum += d; dbl = !dbl;
    }
    return sum % 10 === 0;
  }
  function cardBrand(d) {
    var n = d.length, p2 = +d.slice(0, 2), p3 = +d.slice(0, 3), p4 = +d.slice(0, 4), p6 = +d.slice(0, 6);
    if (d[0] === "4" && (n === 13 || n === 16 || n === 19)) return "visa";
    if (n === 16 && ((p2 >= 51 && p2 <= 55) || (p4 >= 2221 && p4 <= 2720))) return "mastercard";
    if (n === 15 && (p2 === 34 || p2 === 37)) return "amex";
    if (n >= 16 && n <= 19 && (p4 === 6011 || p2 === 65 || (p3 >= 644 && p3 <= 649) || (p6 >= 622126 && p6 <= 622925))) return "discover";
    if (n === 14 && (p2 === 36 || (p3 >= 300 && p3 <= 305) || p2 === 38)) return "diners";
    if (n >= 16 && n <= 19 && p4 >= 3528 && p4 <= 3589) return "jcb";
    if (n >= 16 && n <= 19 && p2 === 62) return "unionpay";
    return null;
  }
  // Numbers card companies publish for testing payment forms.
  var TEST_CARDS = ["4111111111111111", "4242424242424242", "4000056655665556", "4012888888881881", "4000000000000002",
    "4000000000009995", "4000002500003155", "4000000000000077", "4000000000003220", "4012000033330026", "4222222222222",
    "5555555555554444", "5200828282828210", "5105105105105100", "2223003122003222", "2223000048400011",
    "378282246310005", "371449635398431", "378734493671000", "6011111111111117", "6011000990139424",
    "6011981111111113", "30569309025904", "38520000023237", "3566002020360505", "3530111333300000",
    "6200000000000005", "4000000760000002", "4000001240000000", "4000000000000101"];
  var CARD_WORDS = /\b(card|credit|debit|visa|master ?card|amex|american express|discover|cvv|cvc|security code|expiry|expiration|expires|exp:? ?\d{1,2}\/\d{2}|billing|pay(ment)? with)\b/i;
  var CARD = /(?:^|[^\w.\-/#])(\d(?:[ -]?\d){12,18})(?![\w-]|\.\d)/g;
  // Does this run of digit groups look like one card? The group sizes rule out phone numbers,
  // dates and order codes; then the checksum and a known card prefix must agree.
  function cardShape(groups) {
    var digits = groups.join("");
    if (groups.length > 1) {
      var shape = groups.map(function (g) { return g.length; }).join("-");
      if (!/^(4-4-4-[1-7]|4-6-5|4-6-4|4-4-4-4-[1-3])$/.test(shape)) return false;
    }
    return !/^(\d)\1+$/.test(digits) && !!cardBrand(digits) && luhn(digits);
  }
  function cardFindings(text) {
    var out = [], m;
    CARD.lastIndex = 0;
    while ((m = CARD.exec(text))) {
      var raw = m[1], start = m.index + m[0].length - raw.length;
      CARD.lastIndex = start + raw.length;
      // People paste "number exp cvv" on one line, so the run can hold more than the card. Try
      // the whole run, then shorter ones that end at a space or dash (13 digits or more). A run
      // that starts with four groups of four takes those 16 digits first, since a trailing CVV can
      // make the longer run look like an odd-length card. A group of three digits in front (a CVV typed
      // before the number) is dropped on a second pass. A group of four (an expiry such as 1226)
      // is not, since the run stops at 19 digits and dropping it would add false alarms.
      var parts = raw.split(/([ -])/), groups = [], seps = [];
      for (var q = 0; q < parts.length; q++) (q % 2 ? seps : groups).push(parts[q]);
      var found = null;
      for (var skip = 0; skip < 2 && !found; skip++) {
        if (skip && !(groups.length >= 5 && groups[0].length === 3)) break;
        var gs = groups.slice(skip), ss = seps.slice(skip), order = [], n;
        if (gs.length > 4 && gs.slice(0, 4).every(function (g) { return g.length === 4; })) order.push(4);
        for (n = gs.length; n >= 1; n--) if (order.indexOf(n) < 0) order.push(n);
        for (var k = 0; k < order.length && !found; k++) {
          n = order[k];
          var take = gs.slice(0, n), len = take.join("").length;
          if (len < 13) continue;
          var used = ss.slice(0, n - 1).join("");
          if (used && used.replace(/ /g, "") && used.replace(/-/g, "")) continue; // mixed spaces and dashes
          if (cardShape(take)) {
            var lead = skip ? groups[0].length + seps[0].length : 0;
            found = { digits: take.join(""), len: len + used.length, lead: lead };
          }
        }
      }
      if (!found) continue;
      start += found.lead;
      CARD.lastIndex = start + found.len;
      var f = { kind: "card", tier: "likely", start: start, end: start + found.len };
      if (TEST_CARDS.indexOf(found.digits) >= 0) { f.tier = "possible"; f.test = true; }
      else if (CARD_WORDS.test(text.slice(Math.max(0, start - 80), Math.min(text.length, start + found.len + 40)))) f.tier = "strong";
      out.push(f);
    }
    return out;
  }

  // ---- US Social Security numbers ----
  var SSN_WORDS = /\b(ssn|social security|soc\.? ?sec|ssa)\b|\bss ?#/i;
  // Everyday lead-ins right before the number: "my social is", "social:", "ss #", "tax id".
  var SSN_LEAD = /(?:\bsocial(?:\s+(?:security|sec))?(?:\s+(?:number|no\.?|num|#))?|\bss ?#)(?:\s*(?:is|was|are|=|:|#|-))*\s*$/i;
  // The word right after: "489-36-8350 is my social".
  var SSN_TRAIL = /^[\s,;:(\-]*(?:is\s+|was\s+)?(?:my\s+|the\s+|his\s+|her\s+)?(?:ssn|social(?:\s+security)?|soc\.? ?sec)\b/i;
  // Words that often sit beside an SSN on a form. They only firm up a number written with dashes.
  // "1099" counts only when it reads like the tax form. A business tax number (EIN) is a different
  // thing, so a hint is ignored when EIN or employer words are close.
  var SSN_HINTS = /\b(dob|d\.o\.b\.?|date of birth|birth ?date|tax ?id|w-?2|w-?9|form 1099|(?:my|your|the|on)\s+1099|1099[- ]?(?:form|misc|nec|int|div|k|r))\b/i;
  var SSN_BUSINESS = /\b(ein|fein|employer|llc|inc|corp|business|company)\b/i;
  // Famous numbers from ads and examples, never issued to a real person.
  var SSN_SAMPLES = ["078051120", "219099999", "123456789", "111223333"];
  function ssnValid(a, g, s) {
    var A = +a;
    return A !== 0 && A !== 666 && A < 900 && +g !== 0 && +s !== 0 && SSN_SAMPLES.indexOf(a + g + s) < 0;
  }
  function ssnFindings(text) {
    var out = [], m, re = /(?:^|[^\w\-.$#/]|\bss ?#)(\d{3})([- ]?)(\d{2})\2(\d{4})(?![\w\-]|[.,]\d)/gi;
    while ((m = re.exec(text))) {
      var raw = m[1] + m[2] + m[3] + m[2] + m[4], start = m.index + m[0].length - raw.length;
      re.lastIndex = start + raw.length;
      if (!ssnValid(m[1], m[3], m[4])) continue;
      var before = text.slice(Math.max(0, start - 60), start), after = text.slice(start + raw.length, start + raw.length + 20);
      var near = SSN_WORDS.test(before + " " + after) || SSN_LEAD.test(text.slice(Math.max(0, start - 40), start)) || SSN_TRAIL.test(after);
      // Dashes are the usual way to write one; spaces or no gap need a clear lead-in such as the word SSN.
      if (m[2] === "-") out.push({ kind: "ssn", tier: near || (SSN_HINTS.test(before + " " + after) && !SSN_BUSINESS.test(before + " " + after)) ? "strong" : "possible", start: start, end: start + raw.length });
      else if (near) out.push({ kind: "ssn", tier: "likely", start: start, end: start + raw.length });
    }
    return out;
  }

  // ---- API keys and tokens (the same shapes the command line tool checks code for) ----
  // A fresh copy of each pattern per call, so two scans never share a regex's place.
  var JWT_NAME = "Supabase service role key";
  // Bitcoin keys are about moving funds, not turning off a key, so they carry the wallet-key kind
  // (and its advice). Their service id stays, so the name is still the plain one.
  var WALLET_IDS = { "bitcoin-wif": 1, "bip32-xprv": 1 };
  function apiKeyFindings(text, wallet) {
    var out = [], m, pats = KEYS.SECRET_PATTERNS, same = Object.create(null);
    for (var i = 0; i < pats.length; i++) {
      var p = pats[i];
      if (!WALLET_IDS[p.id] !== !wallet) continue;
      if (p.id === "private-key") { privateKeyFindings(text, p, out); continue; }
      var re = new RegExp(p.re.source, p.re.flags.indexOf("g") >= 0 ? p.re.flags : p.re.flags + "g");
      while ((m = re.exec(text))) {
        var sp = KEYS.span(p, m), val = sp.val, start = sp.start, end = start + val.length;
        // Famous example keys from docs and test kits are only worth a look, labelled test.
        var example = KEYS.isExample(val);
        if (!example && KEYS.isPlaceholder(val)) continue;
        // contextFits also holds the rules that stop one key being named twice (an Anthropic key
        // is not an OpenAI key) and the random-looking and checksum tests.
        if (p.id === "square-secret" && squareLookalike(text, start, val)) continue;
        if (!KEYS.contextFits(p, text, start, end)) continue;
        if (p.link && KEYS.dbUrlKind(val) !== "real") continue;
        // The same value found by two patterns is one find.
        if (same[start + ":" + end]) continue;
        same[start + ":" + end] = 1;
        // A Google browser key is meant to be public, so it is only worth a look.
        var f = { kind: wallet ? "wallet-key" : "api-key", tier: p.sev === "low" ? "possible" : "strong", start: start, end: end, service: p.id };
        if (example) { f.tier = "possible"; f.test = true; }
        out.push(f);
      }
    }
    if (wallet) return out;
    var jre = new RegExp(KEYS.JWT_RE.source, KEYS.JWT_RE.flags.indexOf("g") >= 0 ? KEYS.JWT_RE.flags : KEYS.JWT_RE.flags + "g");
    while ((m = jre.exec(text))) {
      // Only the service role token skips the database rules; the anon one is public.
      if (KEYS.jwtRole(m[0]) === "service_role") out.push({ kind: "api-key", tier: "strong", start: m.index, end: m.index + m[0].length, service: "supabase-service-role" });
    }
    return out;
  }

  // Binary data in base64 is full of "EAAAAA" runs, and a word boundary falls after + / or -.
  // (Not after =: KEY=EAAA... is how people write a real token.)
  function squareLookalike(text, start, val) {
    if (val.indexOf("EAAA") !== 0) return false;
    var before = start > 0 ? text.charAt(start - 1) : "";
    return /[+\/-]/.test(before) || /A{4}/.test(val.slice(4));
  }

  // A private key is a BEGIN line, a real body, and an END line. Only the last BEGIN before an
  // END can hold a real body (an earlier one would have the later BEGIN line inside it), so pair
  // each END with that one BEGIN. Both lists are read once, so a paste full of BEGIN lines stays
  // fast. The find covers BEGIN to END, so the cleaner hides all of it.
  function privateKeyFindings(text, p, out) {
    var bre = new RegExp(p.re.source, p.re.flags.indexOf("g") >= 0 ? p.re.flags : p.re.flags + "g"), ere = /-----END [A-Z ]*PRIVATE KEY-----/g;
    var begins = [], m;
    while ((m = bre.exec(text))) begins.push(m.index);
    if (!begins.length) return;
    var b = 0, floor = 0;
    while ((m = ere.exec(text))) {
      var endAt = m.index + m[0].length, last = -1;
      while (b < begins.length && begins[b] < m.index) { if (begins[b] >= floor) last = begins[b]; b++; }
      floor = endAt;
      if (last < 0 || m.index - last > 12000) continue;
      if (!KEYS.hasKeyBody(text.slice(last, endAt), 0)) continue;
      out.push({ kind: "api-key", tier: "strong", start: last, end: endAt, service: "private-key" });
    }
  }

  // Plain name of the service a key belongs to, for a finding's service field.
  function serviceName(id) {
    if (id === "supabase-service-role") return JWT_NAME;
    var pats = (KEYS && KEYS.SECRET_PATTERNS) || [];
    for (var i = 0; i < pats.length; i++) if (pats[i].id === id) return pats[i].name;
    return "API key";
  }

  // ---- plain-words labels for every kind (shared by every tool) ----
  var KINDS = {
    "api-key": { one: "API key or token", many: "API keys and tokens", what: "A password for an app or service. Anyone who has it can use your account, and often your money." },
    "seed-phrase": { one: "seed phrase", many: "seed phrases", what: "The 12 to 24 words that control a crypto wallet. Anyone who has them can empty it." },
    "wallet-keypair": { one: "wallet key file", many: "wallet key files", what: "A list of 64 numbers that is a wallet's private key. Anyone who has it can empty the wallet." },
    "wallet-key": { one: "wallet private key", many: "wallet private keys", what: "A long code that controls a crypto wallet. Anyone who has it can empty the wallet." },
    "card": { one: "card number", many: "card numbers", what: "A credit or debit card number. It can be used for purchases without the card." },
    "ssn": { one: "Social Security number", many: "Social Security numbers", what: "A US Social Security number, used to open credit and file taxes in your name." },
  };

  var PROFILES = {
    // What someone typed to an AI, what the paste guard watches, and what the file cleaner covers.
    lookback: ["api-key", "seed-phrase", "wallet-keypair", "wallet-key", "card", "ssn"],
    guard: ["api-key", "seed-phrase", "wallet-keypair", "wallet-key", "card", "ssn"],
    cleaner: ["api-key", "seed-phrase", "wallet-keypair", "wallet-key", "card", "ssn"],
    // The command line tool checks code for API keys itself (checks/secrets.js), with masking.
    code: ["seed-phrase", "wallet-keypair", "wallet-key"],
  };
  // Raw wallet keys, key files and Bitcoin keys are one pass, so a scan that asks for any of
  // them reads the text once.
  // The code profile leaves Bitcoin and xprv keys to the command line tool's own secrets check.
  function walletFindings(text, kinds, opts) { var out = keyFindings(text); return kinds.indexOf("wallet-key") >= 0 && opts.profile !== "code" ? out.concat(apiKeyFindings(text, true)) : out; }
  var RUN = { "api-key": function (text) { return apiKeyFindings(text, false); }, "seed-phrase": seedFindings, "wallet-keypair": walletFindings, "wallet-key": walletFindings, card: cardFindings, ssn: ssnFindings };

  // Every finding in this text, sorted by place. opts.profile or opts.kinds picks what runs.
  // Text past MAX_TEXT is not scanned, and the result is marked truncated. Callers with bigger
  // text (a whole chat export) scan it in pieces of up to MAX_TEXT that overlap by OVERLAP
  // characters, so a phrase that sits across a cut is still seen whole.
  var MAX_TEXT = 2000000, OVERLAP = 4000;
  function detect(text, opts) {
    opts = opts || {};
    text = String(text == null ? "" : text);
    var truncated = text.length > MAX_TEXT;
    if (truncated) text = text.slice(0, MAX_TEXT);
    var kinds = opts.kinds || PROFILES[opts.profile || "lookback"] || PROFILES.lookback;
    var ran = [], out = [], seedCut = 0, seedCutStrong = 0;
    for (var i = 0; i < kinds.length; i++) {
      var fn = RUN[kinds[i]];
      if (!fn || ran.indexOf(fn) >= 0) continue;
      ran.push(fn);
      var found = fn(text, kinds, opts);
      if (found.cut) { seedCut += found.cut; seedCutStrong += found.cutStrong || 0; }
      for (var j = 0; j < found.length; j++) if (kinds.indexOf(found[j].kind) >= 0) out.push(found[j]);
    }
    out.sort(function (a, b) { return a.start - b.start || b.end - a.end; });
    // A card or SSN inside a wallet key list is part of the list, not a card. One pass: the list
    // is sorted by start, so only the find that reaches furthest so far can contain the next one.
    var keep = [], big = null;
    for (var q = 0; q < out.length; q++) {
      var f = out[q];
      if (big && big.end >= f.end && (big.end - big.start) > (f.end - f.start)) continue;
      keep.push(f);
      if (!big || f.end > big.end) big = f;
    }
    if (truncated) keep.truncated = true;
    // Strong and likely seed phrase finds left out past the cap of MAX_SEEDS, and how many of those were
    // strong (both only set when some were). Left-out sample phrases are not counted.
    if (seedCut) { keep.seedCut = seedCut; keep.seedCutStrong = seedCutStrong; }
    return keep;
  }

  // Counts by kind, strong and likely only unless opts.all. Never includes any matched text.
  function count(findings, opts) {
    var c = {};
    for (var i = 0; i < findings.length; i++) {
      var f = findings[i];
      if (!(opts && opts.all) && (f.tier === "possible" || f.test)) continue;
      c[f.kind] = (c[f.kind] || 0) + 1;
    }
    return c;
  }

  return { detect: detect, count: count, MAX_TEXT: MAX_TEXT, OVERLAP: OVERLAP, MAX_SEEDS: MAX_SEEDS, KINDS: KINDS, PROFILES: PROFILES, sha256: sha256, bip39Valid: bip39Valid, luhn: luhn, cardBrand: cardBrand, serviceName: serviceName, WORDS: WORDS };
});
