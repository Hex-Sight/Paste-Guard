"use strict";
const test = require("node:test");
const assert = require("node:assert");
const fs = require("fs");
const os = require("os");
const path = require("path");
const vm = require("vm");

const ROOT = path.join(__dirname, "..");
const G = require("../src/guard.js");
const D = require("../src/detect.js");
const read = (f) => fs.readFileSync(path.join(ROOT, f), "utf8");

// A wallet's words with a valid checksum, made here so no real wallet is in the repo.
function phrase() {
  const ent = Buffer.alloc(16, 7), cs = D.sha256(ent)[0] >> 4;
  let bits = [...ent].map((b) => b.toString(2).padStart(8, "0")).join("") + cs.toString(2).padStart(4, "0");
  const words = [];
  for (let i = 0; i < 12; i++) words.push(D.WORDS[parseInt(bits.slice(i * 11, i * 11 + 11), 2)]);
  return words.join(" ");
}
const AWS = "AKIA" + "Z7Q2M4N6P8R0T2V4";  // made up; split so key scanners do not count the test file

test("the manifest asks for nothing: no permissions, no background, four chat sites only", () => {
  const m = JSON.parse(read("src/manifest.json"));
  assert.strictEqual(m.manifest_version, 3);
  for (const k of ["permissions", "host_permissions", "optional_permissions", "optional_host_permissions", "background", "web_accessible_resources", "externally_connectable", "content_security_policy"]) {
    assert.ok(!(k in m), "no " + k);
  }
  assert.strictEqual(m.content_scripts.length, 1);
  const cs = m.content_scripts[0];
  assert.deepStrictEqual(cs.matches, ["https://chatgpt.com/*", "https://claude.ai/*", "https://gemini.google.com/*", "https://www.perplexity.ai/*"]);
  assert.deepStrictEqual(cs.js, ["detect-bip39.js", "detect-keys.js", "detect.js", "mask.js", "guard.js"], "the detector and the mask engine load before the guard");
  assert.strictEqual(m.version, "0.2.0");
  assert.strictEqual(cs.all_frames, false);
});

test("the guard and the detector make no network calls and touch no extension or storage APIs", () => {
  const files = ["src/guard.js", "src/mask.js", "src/detect.js", "src/detect-keys.js", "src/detect-bip39.js"];
  for (const f of files) {
    const code = read(f).replace(/\/\*[\s\S]*?\*\//g, "").replace(/\/\/.*$/gm, "");
    assert.doesNotMatch(code, /\bfetch\s*\(|XMLHttpRequest|WebSocket|sendBeacon|EventSource|importScripts|\bchrome\.[a-z]|\bbrowser\.[a-z]|localStorage|sessionStorage|indexedDB|document\.cookie|\beval\s*\(|new Function|innerHTML|insertAdjacentHTML|postMessage/, f);
  }
});

test("check: names kinds and counts, never the text, and skips maybes and test numbers", () => {
  const r = G.check("here is my key " + AWS + " and my card 4532 0151 1283 0366 and my ssn is 512-44-7821");
  assert.strictEqual(r.n, 3);
  assert.deepStrictEqual(Object.keys(r.kinds).sort(), ["api-key", "card", "ssn"]);
  assert.ok(!JSON.stringify(r).includes(AWS.slice(4)));
  assert.strictEqual(G.check("hello there, how are you today").n, 0);
  assert.strictEqual(G.check("test card 4242 4242 4242 4242").n, 0, "a well-known test card is not a find");
  assert.strictEqual(G.check("short").n, 0);
  assert.strictEqual(G.check(phrase()).kinds["seed-phrase"], 1);
});

test("check: a very long paste is read in pieces, and a key in the overlap counts once", () => {
  const pad = "x ".repeat((D.MAX_TEXT - D.OVERLAP + 100) / 2);
  const r = G.check(pad + " key " + AWS + " ");
  assert.strictEqual(r.kinds["api-key"], 1);
  assert.strictEqual(r.cut, false);
  assert.strictEqual(G.check("a".repeat(G.MAX_READ + 10)).cut, true);
});

test("words: plain, with the kind named, and no banned words", () => {
  const one = G.words(G.check(phrase()));
  assert.strictEqual(one.head, "This looks like a seed phrase.");
  assert.match(one.body, /Anyone who has them can empty it\. A chat keeps what you paste in its history\./);
  assert.match(one.foot, /not everything/);
  const key = G.words(G.check("key " + AWS));
  assert.match(key.head, /^This looks like a secret: .+\.$/);
  assert.doesNotMatch(key.head, /\(/);
  const many = G.words(G.check(AWS + " and " + AWS.replace("AKIAZ", "AKIAQ") + " and my ssn is 512-44-7821"));
  assert.match(many.head, /^This holds 3 private things: 2 API keys and tokens, 1 Social Security number\.$/);
  const all = [one, key, many].map((w) => w.head + w.body + w.foot).join(" ") + G.CSS + read("src/manifest.json") + read("README.md");
  assert.doesNotMatch(all, /\b(safe|verified|certified|secure|passed|legit|trusted)\b/i);
  assert.doesNotMatch(all, /\bGO\b|—/);
});

// ---- a small stand-in browser, enough to run a paste through the guard ----
function fakeWindow() {
  const listeners = {};
  function node(tag) {
    const n = {
      tagName: String(tag).toUpperCase(), children: [], attrs: {}, listeners: {}, textContent: "", parent: null,
      setAttribute(k, v) { this.attrs[k] = String(v); }, appendChild(c) { c.parent = this; this.children.push(c); return c; },
      addEventListener(t, fn) { (this.listeners[t] = this.listeners[t] || []).push(fn); },
      remove() { if (this.parent) this.parent.children.splice(this.parent.children.indexOf(this), 1); this.parent = null; },
      focus() { win.focused = this; if (this.shadowOf) this.shadowOf.activeElement = this; },
      attachShadow(o) { assert.strictEqual(o.mode, "closed"); this.shadow = node("#shadow"); this.shadow.adoptedStyleSheets = []; return this.shadow; },
      dispatchEvent(ev) { win.dispatched.push(ev); (this.listeners[ev.type] || []).forEach((fn) => fn(ev)); return !ev.defaultPrevented; },
    };
    return n;
  }
  const body = node("body");
  const win = {
    focused: null, dispatched: [], commands: [], timers: [],
    setTimeout(fn) { win.timers.push(fn); },
    flush() { while (win.timers.length) win.timers.shift()(); },
    addEventListener(t, fn) { (listeners[t] = listeners[t] || []).push(fn); },
    removeEventListener(t, fn) { listeners[t] = (listeners[t] || []).filter((f) => f !== fn); },
    fire(t, ev) { (listeners[t] || []).forEach((fn) => fn(ev)); },
    getSelection: () => ({ rangeCount: 0 }),
    CSSStyleSheet: function () { this.replaceSync = (css) => { this.css = css; }; },
    DataTransfer: function () { const d = {}; this.setData = (k, v) => { d[k] = v; }; this.getData = (k) => d[k] || ""; this.items = { add() {} }; },
    ClipboardEvent: function (type, o) { this.type = type; this.clipboardData = o.clipboardData; this.defaultPrevented = false; this.preventDefault = () => { this.defaultPrevented = true; }; },
    document: {
      body, documentElement: body,
      get activeElement() { return win.focused || body; },
      createElement: (t) => node(t), createElementNS: (ns, t) => node(t),
      execCommand(cmd, ui, value) { win.commands.push([cmd, value]); return true; },
    },
  };
  win.window = win; win.self = win;
  return win;
}
function pasteEvent(text, target) {
  return {
    isTrusted: true, target, prevented: false, stopped: false,
    clipboardData: { types: ["text/plain", "text/html"], files: [], getData: (t) => (t === "text/plain" ? text : t === "text/html" ? "<p>" + text + "</p>" : "") },
    preventDefault() { this.prevented = true; }, stopImmediatePropagation() { this.stopped = true; },
  };
}
function load(win) {
  const ctx = vm.createContext(win);
  for (const f of ["src/detect-bip39.js", "src/detect-keys.js", "src/detect.js", "src/mask.js", "src/guard.js"]) vm.runInContext(read(f), ctx);
  return ctx;
}
function guardBox(win) {
  const host = win.document.body.children.find((c) => c.tagName === "HEXSIGHT-PASTE-GUARD");
  return host && host.shadow.children.find((c) => c.attrs.class === "wrap");
}
const find = (n, cls) => (n.attrs && n.attrs.class === cls ? n : n.children.map((c) => find(c, cls)).find(Boolean));

test("a paste with a key is held; Don't paste drops it and puts focus back", () => {
  const win = fakeWindow();
  load(win);
  const box = win.document.createElement("div");
  box.attrs.contenteditable = "true";
  const ev = pasteEvent("deploy with " + AWS, box);
  win.fire("paste", ev);
  assert.ok(ev.prevented && ev.stopped, "held before the site sees it");
  const ui = guardBox(win);
  assert.ok(ui, "the warning is up");
  assert.strictEqual(ui.attrs.role, "alertdialog");
  assert.match(JSON.stringify(ui, (k, v) => (k === "parent" ? undefined : v)), /a secret: AWS access key/);
  assert.ok(!JSON.stringify(ui, (k, v) => (k === "parent" ? undefined : v)).includes(AWS.slice(4)), "the warning never shows the key");
  const stop = find(ui, "stop");
  assert.strictEqual(win.focused, stop, "Don't paste has focus");
  stop.listeners.click[0]();
  assert.strictEqual(guardBox(win), undefined, "the warning is gone");
  assert.strictEqual(win.focused, box);
  assert.strictEqual(win.dispatched.length + win.commands.length, 0, "nothing was pasted");
});

test("Paste anyway replays the paste to a rich editor, or types it into a plain field", () => {
  // A rich editor that handles the replayed paste itself.
  const win = fakeWindow();
  load(win);
  const editor = win.document.createElement("div");
  editor.addEventListener("paste", (e) => { editor.got = e.clipboardData.getData("text/html"); e.preventDefault(); });
  win.fire("paste", pasteEvent("key " + AWS, editor));
  find(guardBox(win), "go").listeners.click[0]();
  assert.strictEqual(editor.got, undefined, "the replay waits one tick for the editor");
  win.flush();
  assert.strictEqual(editor.got, "<p>key " + AWS + "</p>", "the site gets the same paste, formatting and all");
  assert.strictEqual(win.commands.length, 0);
  // A plain text box: typed in where the cursor was.
  const win2 = fakeWindow();
  load(win2);
  const field = win2.document.createElement("textarea");
  field.selectionStart = 3; field.selectionEnd = 3;
  field.setSelectionRange = (a, b) => { field.sel = [a, b]; };
  win2.fire("paste", pasteEvent("ssn is 512-44-7821", field));
  find(guardBox(win2), "go").listeners.click[0]();
  win2.flush();
  assert.deepStrictEqual(field.sel, [3, 3]);
  assert.deepStrictEqual(win2.commands, [["insertText", "ssn is 512-44-7821"]]);
});

const KEYMAIL = "deploy with key " + AWS + " and mail me at dana.whitfield@example.com";
const textOf = (n) => JSON.stringify(n, (k, v) => (k === "parent" || k === "listeners" ? undefined : v));

test("Paste with it hidden: the whole paste goes in as plain text with placeholders, and no original values", () => {
  // A plain text box: typed in where the cursor was.
  const win = fakeWindow();
  load(win);
  const field = win.document.createElement("textarea");
  field.selectionStart = 4; field.selectionEnd = 4;
  field.setSelectionRange = (a, b) => { field.sel = [a, b]; };
  const ev = pasteEvent(KEYMAIL, field);
  win.fire("paste", ev);
  assert.ok(ev.prevented && ev.stopped);
  const ui = guardBox(win), hide = find(ui, "hide");
  assert.ok(hide, "the third button shows when something was found");
  assert.strictEqual(hide.textContent, "Paste with it hidden");
  hide.listeners.click[0]();
  assert.strictEqual(win.timers.length, 2, "one tick to paste, one to take the note down");
  win.timers.shift()();  // the paste lands; the note is still up
  assert.strictEqual(win.commands.length, 1);
  const [cmd, value] = win.commands[0];
  assert.strictEqual(cmd, "insertText");
  assert.match(value, /\[Key 1\]/);
  assert.match(value, /\[Email 1\]/);
  assert.ok(!value.includes(AWS) && !value.includes("AKIA") && !value.includes("dana.whitfield") && !value.includes("example.com"), "none of the originals");
  assert.ok(value.startsWith("deploy with key ") && value.includes(" and mail me at "), "the rest of the text is kept");
  assert.deepStrictEqual(field.sel, [4, 4], "the cursor is back where it was");
  assert.strictEqual(win.focused, field);
  // The warning turns into a short note with the engine's line and the link to /guard, then goes.
  const note = guardBox(win);
  assert.ok(note, "the note is up");
  assert.ok(!find(note, "stop") && !find(note, "go") && !find(note, "hide"), "no buttons on the note");
  const foot = find(note, "foot note");
  assert.match(foot.textContent, /^Masked 1 key and 1 email\./);
  assert.match(foot.textContent, /cannot put values back/);
  const link = foot.children.find((c) => c.tagName === "A");
  assert.strictEqual(link.attrs.href, "https://hexsight.vercel.app/guard");
  assert.strictEqual(link.attrs.rel, "noopener noreferrer");
  assert.ok(!textOf(note).includes("AKIA") && !textOf(note).includes("dana.whitfield"), "the note never shows the values");
  win.flush();
  assert.strictEqual(guardBox(win), undefined, "gone after its few seconds");
  // A new paste is held again, so the first one is done with.
  const again = pasteEvent("key " + AWS, field);
  win.fire("paste", again);
  assert.ok(again.prevented && guardBox(win));
});

test("Paste with it hidden: a rich editor gets one plain text paste, no formatting and no files", () => {
  const win = fakeWindow();
  load(win);
  const editor = win.document.createElement("div");
  let got = null;
  editor.addEventListener("paste", (e) => { got = { plain: e.clipboardData.getData("text/plain"), html: e.clipboardData.getData("text/html") }; e.preventDefault(); });
  const ev = pasteEvent(KEYMAIL, editor);
  ev.clipboardData.files = [{ name: "a.png" }];
  win.fire("paste", ev);
  find(guardBox(win), "hide").listeners.click[0]();
  assert.strictEqual(got, null, "the paste lands one tick later");
  win.flush();
  assert.ok(got && got.plain.includes("[Key 1]") && got.plain.includes("[Email 1]"));
  assert.ok(!got.plain.includes(AWS) && !got.plain.includes("dana.whitfield"));
  assert.strictEqual(got.html, "", "no formatted version goes through");
  assert.strictEqual(win.commands.length, 0);
});

test("Paste with it hidden: masks everything, not only the find that set off the warning", () => {
  const win = fakeWindow();
  load(win);
  const field = win.document.createElement("textarea");
  field.setSelectionRange = () => {};
  win.fire("paste", pasteEvent("card 4532 0151 1283 0366, mail jo.park@example.com, call 415-555-0199, ssn is 512-44-7821, key " + AWS, field));
  find(guardBox(win), "hide").listeners.click[0]();
  win.flush();
  const v = win.commands[0][1];
  for (const bad of ["4532", "jo.park", "415-555", "512-44", AWS]) assert.ok(!v.includes(bad), bad);
  for (const tag of ["[Card 1]", "[Email 1]", "[Phone 1]", "[SSN 1]", "[Key 1]"]) assert.ok(v.includes(tag), tag);
});

test("the third button is only there when something was found, and only with the mask engine on the page", () => {
  // Nothing found: no warning at all.
  const quiet = fakeWindow();
  load(quiet);
  const q = pasteEvent("a normal question about Lisbon hotels", quiet.document.createElement("div"));
  quiet.fire("paste", q);
  assert.ok(!q.prevented && guardBox(quiet) === undefined);
  // Only a cut count (nothing firm found): the warning shows, with no third button.
  const w = G.words({ n: 0, seedCut: 3, order: [], kinds: {}, services: [], more: false });
  const win0 = fakeWindow();
  load(win0);
  const ui0 = G.show(win0, { n: 0, seedCut: 3, order: [], kinds: {}, services: [], more: false }, () => {}, () => {});
  assert.strictEqual(ui0.hide, null);
  assert.ok(w.head);
  // The engine missing: the two old buttons only.
  const win = fakeWindow();
  const ctx = vm.createContext(win);
  for (const f of ["src/detect-bip39.js", "src/detect-keys.js", "src/detect.js", "src/guard.js"]) vm.runInContext(read(f), ctx);
  win.fire("paste", pasteEvent(KEYMAIL, win.document.createElement("div")));
  assert.ok(guardBox(win) && !find(guardBox(win), "hide"));
});

test("Paste with it hidden: if anything private would still be in the result, nothing is pasted", () => {
  const win = fakeWindow();
  load(win);
  win.HexSightMask = { mask: (t) => ({ text: t, key: [], counts: {}, cut: false, line: "x" }) };  // an engine that hides nothing
  const field = win.document.createElement("textarea");
  field.setSelectionRange = () => {};
  win.fire("paste", pasteEvent(KEYMAIL, field));
  find(guardBox(win), "hide").listeners.click[0]();
  win.flush();
  assert.strictEqual(win.commands.length + win.dispatched.length, 0, "nothing was pasted");
  const ui = guardBox(win);
  assert.ok(ui, "the warning stays up");
  assert.ok(!find(ui, "hide"), "the button is gone");
  assert.match(textOf(ui), /could not hide everything/);
  find(ui, "go").listeners.click[0]();
  win.flush();
  assert.deepStrictEqual(win.commands, [["insertText", KEYMAIL]], "Paste anyway still works as before");
});

test("Tab cycles all three buttons, and Shift+Tab goes back", () => {
  const win = fakeWindow();
  load(win);
  const box = win.document.createElement("div");
  win.fire("paste", pasteEvent(KEYMAIL, box));
  const ui = guardBox(win), stop = find(ui, "stop"), go = find(ui, "go"), hide = find(ui, "hide");
  const tab = (shiftKey) => { const e = { key: "Tab", shiftKey, prevented: false, preventDefault() { this.prevented = true; }, stopImmediatePropagation() {} }; win.fire("keydown", e); assert.ok(e.prevented); };
  const host = win.document.body.children.find((c) => c.tagName === "HEXSIGHT-PASTE-GUARD");
  for (const b of [stop, go, hide]) b.shadowOf = host.shadow;
  host.shadow.activeElement = stop;
  assert.strictEqual(win.focused, stop);
  tab(); assert.strictEqual(win.focused, go);
  tab(); assert.strictEqual(win.focused, hide);
  tab(); assert.strictEqual(win.focused, stop, "wraps around");
  tab(true); assert.strictEqual(win.focused, hide, "Shift+Tab goes back");
  assert.strictEqual(win.commands.length + win.dispatched.length, 0, "nothing was pasted");
});

test("Escape closes the warning without pasting; plain text and replayed pastes go straight through", () => {
  const win = fakeWindow();
  load(win);
  const box = win.document.createElement("div");
  win.fire("paste", pasteEvent(phrase(), box));
  assert.ok(guardBox(win));
  win.fire("keydown", { key: "Escape", preventDefault() {}, stopImmediatePropagation() {} });
  assert.strictEqual(guardBox(win), undefined);
  assert.strictEqual(win.commands.length, 0);
  const plain = pasteEvent("a normal question about Lisbon hotels", box);
  win.fire("paste", plain);
  assert.ok(!plain.prevented);
  const replay = pasteEvent("key " + AWS, box);
  replay.isTrusted = false;
  win.fire("paste", replay);
  assert.ok(!replay.prevented, "the guard's own replay is not stopped again");
});

test("the build copies every file the browser loads", () => {
  const { build } = require("../build.js");
  const out = fs.mkdtempSync(path.join(os.tmpdir(), "hsg-"));
  build(out);
  assert.deepStrictEqual(fs.readdirSync(out).sort(), ["detect-bip39.js", "detect-keys.js", "detect.js", "guard.js", "manifest.json", "mask.js"]);
  assert.strictEqual(fs.readFileSync(path.join(out, "detect.js"), "utf8"), read("src/detect.js"));
  fs.rmSync(out, { recursive: true, force: true });
  assert.match(read(".gitignore"), /^dist\/?$/m);
  assert.strictEqual(JSON.parse(read("package.json")).private, true, "never published to npm");
});

test("a paste of more than 50 sample seed phrases goes straight through: no real phrase was cut", () => {
  const sample = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
  const win = fakeWindow();
  load(win);
  const ev = pasteEvent(Array.from({ length: 60 }, () => "seed words: " + sample).join("\nQQ\n"), win.document.createElement("div"));
  win.fire("paste", ev);
  assert.ok(!ev.prevented && !ev.stopped, "not held");
  assert.strictEqual(guardBox(win), undefined, "no warning");
});

test("a paste with more than 50 real seed phrases is held, and the warning says some were not checked", () => {
  const win = fakeWindow();
  load(win);
  const ev = pasteEvent(Array.from({ length: 60 }, () => "my seed phrase: " + phrase()).join("\nQQ\n"), win.document.createElement("div"));
  win.fire("paste", ev);
  assert.ok(ev.prevented && ev.stopped, "held");
  const ui = JSON.stringify(guardBox(win), (k, v) => (k === "parent" ? undefined : v));
  assert.match(ui, /Stopped after 50 seed phrase matches\. 10 more were not checked\./);
});

test("a second paste while the warning is up is held too, and the first paste's place is kept", () => {
  const win = fakeWindow();
  load(win);
  const field = win.document.createElement("textarea");
  field.selectionStart = 2; field.selectionEnd = 2;
  field.setSelectionRange = (a, b) => { field.sel = [a, b]; };
  win.focused = field;
  win.fire("paste", pasteEvent("key " + AWS, field));
  const first = guardBox(win);
  assert.ok(first);
  assert.strictEqual(win.document.body.children.find((c) => c.tagName === "HEXSIGHT-PASTE-GUARD").attrs.popover, "manual", "the warning sits in the top layer");
  // Focus is on the warning's button now. Another paste, with or without a secret, goes nowhere.
  const again = pasteEvent("just some words here", win.document.body);
  win.fire("paste", again);
  assert.ok(again.prevented && again.stopped);
  assert.strictEqual(guardBox(win), first, "still the first warning");
  find(first, "go").listeners.click[0]();
  win.flush();
  assert.deepStrictEqual(field.sel, [2, 2]);
  assert.strictEqual(win.focused, field);
  assert.deepStrictEqual(win.commands, [["insertText", "key " + AWS]]);
});

test("single-line fields are left alone: sites ask for keys there on purpose", () => {
  const win = fakeWindow();
  load(win);
  const input = win.document.createElement("input");
  const ev = pasteEvent("sk_live_" + "4eC39HqLyjWDarjtT1zdp7dc" + " and " + AWS, input);
  win.fire("paste", ev);
  assert.ok(!ev.prevented);
  assert.strictEqual(guardBox(win), undefined);
});

test("long card-like IDs in code are not cards, unless grouped or near card words", () => {
  assert.strictEqual(G.check('{"order_id": 4539148803436467, "row": 4532015112830366}').n, 0);
  assert.strictEqual(G.check("my card 4532015112830366 exp 04/29").kinds.card, 1);
  assert.strictEqual(G.check("number is 4532 0151 1283 0366 thanks").kinds.card, 1);
});

test("more than 50 seed phrases: only real cuts are counted, and the warning says how many", () => {
  const sample = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
  // Sample phrases only: capped, but nothing real was left out, so the guard stays quiet.
  const only = G.check(Array.from({ length: 60 }, () => "seed words: " + sample).join("\nQQ\n"));
  assert.strictEqual(only.n, 0);
  assert.strictEqual(only.seedCut, 0);
  // Sample phrases, then a real one: it is counted and nothing real was cut.
  const mixed = G.check(Array.from({ length: 50 }, () => "seed words: " + sample).join("\nQQ\n") + "\nmy seed phrase: " + phrase());
  assert.strictEqual(mixed.kinds["seed-phrase"], 1);
  assert.strictEqual(mixed.seedCut, 0);
  // More real phrases than the scan reads: the cut is counted and said.
  const many = G.check(Array.from({ length: 60 }, () => "my seed phrase: " + phrase()).join("\nQQ\n"));
  assert.strictEqual(many.seedCut, 10);
  assert.match(G.words(many).foot, /Stopped after 50 seed phrase matches\. 10 more were not checked\./);
  // Under the cap: nothing extra.
  assert.strictEqual(G.check("seed words: " + phrase()).seedCut, 0);
  assert.ok(!/not checked/.test(G.words(G.check("seed words: " + phrase())).foot));
  // If a cut is ever the only thing found, the words say so instead of a count of nothing.
  const w = G.words({ n: 0, seedCut: 3, order: [], kinds: {}, services: [], more: false });
  assert.strictEqual(w.head, "This paste holds more wallet word lists than HexSight checks.");
  assert.match(w.foot, /3 more matches were not checked\./);
});

test("counting stops at 50, so a huge paste can't freeze the page", () => {
  const keys = Array.from({ length: 80 }, (_, i) => "AKIA" + String(i).padStart(2, "0") + "Z7Q2M4N6P8R0T2").join(" \n");
  const r = G.check(keys);
  assert.strictEqual(r.n, G.MOST);
  assert.strictEqual(r.more, true);
  assert.strictEqual(G.words(r).head, "This holds 50 or more private things.");
  assert.ok(G.MAX_READ <= 2000000);
});

// ---- cards with an expiry or CVV, SSN lead-ins and Gemini keys in Paste Guard ----
test("check: a card with its expiry or CVV on the same line is caught, with no card word needed", () => {
  for (const t of ["5425 2334 3010 9903 12/26 cvv 123", "4539148803436467 123", "4539148803436467 04/27 991", "number 4539148803436467"]) {
    assert.strictEqual(G.check(t).kinds.card, 1, t);
  }
  assert.strictEqual(G.words(G.check("4539148803436467 123")).head, "This looks like a card number.");
});

test("check: an unspaced card-shaped number counts when it stands alone in prose", () => {
  assert.strictEqual(G.check("here you go\n4532015112830366\nthanks").kinds.card, 1);
  assert.strictEqual(G.check("it is 4532015112830366.").kinds.card, 1);
});

test("check: order IDs, tracking numbers, phone numbers and timestamps stay quiet", () => {
  const quiet = [
    '{"order_id": 4539148803436467, "row": 4532015112830366}',
    "order_id=4539148803436467",
    "Order 4539148803436467 shipped",
    "tracking number 4539148803436467",
    "invoice no. 4532015112830366",
    "ref: 4532015112830366",
    "id,total\n4532015112830366,19.99",
    "'4532015112830366'",
    "Tracking 9400 1118 9922 3456 7890 12 and 1Z999AA10123456784",
    "Call +1 (201) 555-0143 or 201-555-0143 or 2015550143",
    "ts 1763731325123 at 2026-11-21 14:22:05",
    "ID 1000234567 and 20261121142205",
    "1234 5678 9012 3456 12/26",
  ];
  for (const q of quiet) assert.strictEqual(G.check(q).n, 0, q);
});

test("check: 'my social is' and a Gemini key warn, a Google maps key does not", () => {
  assert.strictEqual(G.check("my social is 489-36-8350").kinds.ssn, 1);
  assert.strictEqual(G.check("ss# 489-36-8350").kinds.ssn, 1);
  assert.strictEqual(G.check("ref 489-36-8350").n, 0, "a bare dashed number is still only a maybe");
  const key = "AIza" + "SyB3x".repeat(7);
  const r = G.check("GEMINI_API_KEY=" + key);
  assert.strictEqual(r.kinds["api-key"], 1);
  assert.deepStrictEqual(r.services, ["gemini-key"]);
  assert.strictEqual(G.words(r).head, "This looks like a secret: Google AI (Gemini) key.");
  assert.ok(!JSON.stringify(r).includes(key.slice(8)));
  assert.strictEqual(G.check("maps key " + key).n, 0);
});

test("check: a Bitcoin or xprv key warns as a wallet key, with advice about the wallet, not an API key", () => {
  const crypto = require("crypto"), sha = (b) => crypto.createHash("sha256").update(b).digest(), A = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
  const b58 = (buf) => { let n = BigInt("0x" + buf.toString("hex")), o = ""; while (n > 0n) { o = A[Number(n % 58n)] + o; n /= 58n; } return o; };
  const withSum = (p) => b58(Buffer.concat([p, sha(sha(p)).subarray(0, 4)])), key = sha(Buffer.from("hexsight guard test only"));
  const wif = withSum(Buffer.concat([Buffer.from([0x80]), key, Buffer.from([1])]));
  const xprv = withSum(Buffer.concat([Buffer.from("0488ade4", "hex"), Buffer.alloc(9), sha(Buffer.from("chain")), Buffer.from([0]), key]));
  for (const k of [wif, xprv]) {
    const r = G.check("here is my key " + k);
    assert.deepStrictEqual(r.kinds, { "wallet-key": 1 });
    assert.deepStrictEqual(r.order, ["wallet-key"]);
    const w = G.words(r);
    assert.strictEqual(w.head, "This looks like a wallet private key.");
    assert.match(w.body, /empty the wallet/);
    assert.doesNotMatch(w.body, /account/, "not the API key advice");
    assert.ok(!JSON.stringify(r).includes(k.slice(6, 20)));
  }
  assert.deepStrictEqual(G.check(wif + "\n" + xprv).kinds, { "wallet-key": 2 });
});

test("check: a spreadsheet paste of order IDs stays quiet, as TSV or CSV; a card in a sentence still warns", () => {
  const quiet = [
    "Order ID\tTotal\n4532015112830366\t19.99\n4916338506082832\t5.00",
    "Order ID,Total\n4532015112830366,19.99\n4916338506082832,5.00",
    "Order ID\n4532015112830366\n4916338506082832\n4532015112830366",
    "Tracking numbers\n4532015112830366\n4916338506082832",
    "Date\tOrder\t4532015112830366",
    "19.99\t4532015112830366",
  ];
  for (const q of quiet) assert.strictEqual(G.check(q).n, 0, JSON.stringify(q));
  assert.strictEqual(G.check("please charge 4532015112830366 for the stay").kinds.card, 1);
  assert.strictEqual(G.check("here you go\n4532015112830366\nthanks").kinds.card, 1);
  assert.strictEqual(G.check("Name\tCard\nJo\tcard 4532015112830366").kinds.card, 1, "card words still win");
});

test("check: a trailing CVV on a Stripe test card is not a find; EINs are not SSNs; maps keys do not warn", () => {
  assert.strictEqual(G.check("4242 4242 4242 4242 105").n, 0);
  assert.strictEqual(G.check("6011 1111 1111 1117 109").n, 0);
  for (const q of ["Tax ID: 471234567", "TIN: 846123457", "EIN / tax id: 471234567 for the LLC"]) assert.strictEqual(G.check(q).n, 0, q);
  const key = "AIza" + "SyB3x".repeat(7);
  assert.strictEqual(G.check("NEXT_PUBLIC_GOOGLE_API_KEY=" + key).n, 0);
  assert.strictEqual(G.check('<script src="https://maps.googleapis.com/maps/api/js?key=' + key + '&callback=initMap"></script><a href="/gemini">Gemini</a>').n, 0);
  assert.strictEqual(G.check("GOOGLE_GENERATIVE_AI_API_KEY=" + key).kinds["api-key"], 1);
  assert.strictEqual(G.check("SS#489-36-8350").kinds.ssn, 1);
});

test("check: a long pasted ID column stays quiet all the way down, and keeps one linear pass", () => {
  const ids = [];
  for (let i = 0; ids.length < 400; i++) { const s = "4532" + String(1e11 + i * 7919).padStart(12, "0"); if (D.luhn(s)) ids.push(s); }
  assert.strictEqual(G.check("Order ID\n" + ids.slice(0, 150).join("\n")).n, 0, "150 rows");
  assert.strictEqual(G.check("Order ID\n" + ids.join("\n")).n, 0, "400 rows");
  assert.strictEqual(G.check("Order ID\tTotal\n" + ids.slice(0, 150).map((x) => x + "\t5.00").join("\n")).n, 0);
  assert.ok(G.check(ids.join("\n")).n > 0, "with no header the column still warns");
  const t = Date.now();
  G.check("order_id\n" + ids.join("\n") + "\n" + ids.join("\n"));
  assert.ok(Date.now() - t < 2000);
});

test("check: a Gemini key beside Maps words still warns; a Map key does not", () => {
  const K = "AIza" + "SyB3x".repeat(7);
  assert.strictEqual(G.check("GEMINI_API_KEY=" + K + "  # also used for the maps page").kinds["api-key"], 1);
  assert.strictEqual(G.check('{"GEMINI_API_KEY":"' + K + '","FIREBASE_PROJECT_ID":"demo"}').kinds["api-key"], 1);
  assert.strictEqual(G.check("GOOGLE_MAP_API_KEY=" + K).n, 0);
  assert.strictEqual(G.check("cvv 123 5425 2334 3010 9903").kinds.card, 1);
  assert.strictEqual(G.check("4532-0151-1283-0366-5425").n, 0);
  assert.strictEqual(G.check("9400 4532 0151 1283 0366 12").n, 0);
  const K2 = "AIza" + "SyB3x".repeat(7);
  assert.strictEqual(G.check('apiKey: "' + K2 + '", model: "gemini-2.0-flash" }); const out = items.map(x => x.text);').kinds["api-key"], 1);
  assert.strictEqual(G.check("here is the key " + K2 + " for gemini, can you map out the request?").kinds["api-key"], 1);
});
