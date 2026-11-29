/*
 * Secret shapes HexSight looks for: API keys, tokens, database links and private keys.
 *
 * Shared by the command line tool, the website's Security agent, and the private pages and
 * paste guard (through detect.js), so they always agree. UMD and pure: no DOM, no Node APIs,
 * no network. In Node it is required; in a browser it is window.HexSightKeys.
 * patterns.js is a thin shim over this file, kept so its callers did not change.
 *
 * High-signal patterns only. A pattern that fires on ordinary code would teach people to
 * ignore the tool, so each one needs a vendor prefix or an exact shape.
 */
(function (root, factory) {
  if (typeof module === "object" && module.exports) module.exports = factory();
  else root.HexSightKeys = factory();
})(typeof self !== "undefined" ? self : this, function () {
  "use strict";

  // ---- SHA-256 (small, synchronous; used for the seed phrase checksum and the Bitcoin key checksums) ----
  var K = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2];
  function sha256(bytes) {
    var len = bytes.length, bitHi = Math.floor(len / 0x20000000), bitLo = (len * 8) >>> 0;
    var total = ((len + 9 + 63) >> 6) << 6, m = new Uint8Array(total);
    m.set(bytes); m[len] = 0x80;
    m[total - 8] = bitHi >>> 24; m[total - 7] = bitHi >>> 16; m[total - 6] = bitHi >>> 8; m[total - 5] = bitHi;
    m[total - 4] = bitLo >>> 24; m[total - 3] = bitLo >>> 16; m[total - 2] = bitLo >>> 8; m[total - 1] = bitLo;
    var h = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
    var w = new Array(64);
    for (var off = 0; off < total; off += 64) {
      for (var i = 0; i < 16; i++) w[i] = (m[off + i * 4] << 24) | (m[off + i * 4 + 1] << 16) | (m[off + i * 4 + 2] << 8) | m[off + i * 4 + 3];
      for (i = 16; i < 64; i++) {
        var a = w[i - 15], b = w[i - 2];
        var s0 = ((a >>> 7) | (a << 25)) ^ ((a >>> 18) | (a << 14)) ^ (a >>> 3);
        var s1 = ((b >>> 17) | (b << 15)) ^ ((b >>> 19) | (b << 13)) ^ (b >>> 10);
        w[i] = (w[i - 16] + s0 + w[i - 7] + s1) | 0;
      }
      var A = h[0], B = h[1], C = h[2], D = h[3], E = h[4], F = h[5], G = h[6], H = h[7];
      for (i = 0; i < 64; i++) {
        var S1 = ((E >>> 6) | (E << 26)) ^ ((E >>> 11) | (E << 21)) ^ ((E >>> 25) | (E << 7));
        var t1 = (H + S1 + ((E & F) ^ (~E & G)) + K[i] + w[i]) | 0;
        var S0 = ((A >>> 2) | (A << 30)) ^ ((A >>> 13) | (A << 19)) ^ ((A >>> 22) | (A << 10));
        var t2 = (S0 + ((A & B) ^ (A & C) ^ (B & C))) | 0;
        H = G; G = F; F = E; E = (D + t1) | 0; D = C; C = B; B = A; A = (t1 + t2) | 0;
      }
      h[0] = (h[0] + A) | 0; h[1] = (h[1] + B) | 0; h[2] = (h[2] + C) | 0; h[3] = (h[3] + D) | 0;
      h[4] = (h[4] + E) | 0; h[5] = (h[5] + F) | 0; h[6] = (h[6] + G) | 0; h[7] = (h[7] + H) | 0;
    }
    var out = new Uint8Array(32);
    for (i = 0; i < 8; i++) { out[i * 4] = h[i] >>> 24; out[i * 4 + 1] = h[i] >>> 16; out[i * 4 + 2] = h[i] >>> 8; out[i * 4 + 3] = h[i]; }
    return out;
  }


  // The same pattern text with every letter matching either case, so part of a pattern can ignore
  // case while the rest stays exact (the AWS name words ignore case, the AKIA key ID does not).
  function anyCase(src) { return src.replace(/[a-z]/g, function (c) { return "[" + c + c.toUpperCase() + "]"; }); }

  var SECRET_PATTERNS = [
    { id: "aws-key", name: "AWS access key", sev: "critical", re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
      why: "With this key, anyone can use your Amazon Web Services account and run up your bill or read your data.",
      fix: "Delete the key in AWS (IAM, Security credentials) today, make a new one, and keep it only on your server." },
    { id: "stripe-secret", name: "Stripe secret key", sev: "critical", re: /\b(?:sk|rk)_live_[0-9a-zA-Z]{20,}\b/g,
      why: "A live Stripe secret key lets anyone issue refunds, read customers and move money in your Stripe account.",
      fix: "Roll the key in the Stripe dashboard (Developers, API keys) now. Only the pk_live publishable key belongs in front-end code." },
    { id: "github-token", name: "GitHub token", sev: "critical", re: /\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,})\b/g,
      why: "This token can read or change your code on GitHub, depending on what it was allowed to do.",
      fix: "Revoke it at github.com/settings/tokens and use a server-side secret instead." },
    { id: "openai-key", name: "OpenAI API key", sev: "critical", re: /\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{32,}\b/g,
      why: "Anyone can run AI requests on your account with this key, and you pay for them.",
      fix: "Revoke it in the OpenAI dashboard and call the API from your server, never from the browser." },
    { id: "anthropic-key", name: "Anthropic API key", sev: "critical", re: /\bsk-ant-[A-Za-z0-9_-]{20,}\b/g,
      why: "Anyone can run AI requests on your account with this key, and you pay for them.",
      fix: "Revoke it in the Anthropic Console and call the API from your server, never from the browser." },
    { id: "private-key", name: "Private key", sev: "critical", re: /-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----/g,
      why: "A private key is the master secret for a certificate, server or wallet. Anyone holding it can pretend to be you.",
      fix: "Treat the key as stolen: replace it everywhere it is used, then remove it from the site." },
    { id: "db-url", link: true, name: "Database password in a connection link", sev: "critical", re: /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|amqp):\/\/[^\s'"`@/:]+:[^\s'"`@/]{3,}@[^\s'"`/]+/g,
      why: "This link holds a database user name and password. Anyone can connect and read or wipe your data.",
      fix: "Change the database password now and keep the connection link in a server-only environment variable." },
    { id: "sendgrid-key", name: "SendGrid API key", sev: "critical", re: /\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b/g,
      why: "Anyone can send email as your company with this key, which is how phishing campaigns start.",
      fix: "Delete the key in SendGrid (Settings, API Keys) and send email from your server." },
    { id: "slack-token", name: "Slack token or webhook", sev: "high", re: /\b(?:xox[baprs]-[A-Za-z0-9-]{10,}|https:\/\/hooks\.slack\.com\/services\/T[A-Z0-9]+\/B[A-Z0-9]+\/[A-Za-z0-9]+)/g,
      why: "Anyone can post messages into your Slack, or read it if this is a user token.",
      fix: "Revoke it in the Slack app settings and move the call to your server." },
    { id: "square-secret", name: "Square access token", sev: "critical", re: /\b(?:sq0csp-[0-9A-Za-z_-]{43}|EAAA[a-zA-Z0-9_-]{60})\b/g,
      why: "A Square secret lets anyone act on your payments account.",
      fix: "Revoke it in the Square developer dashboard and keep it server-side." },
    // "key-" plus 32 hex is also how many build tools name cache keys, so only count it near the word mailgun
    { id: "mailgun-key", name: "Mailgun API key", sev: "high", re: /\bkey-[0-9a-f]{32}\b/g, near: /mailgun/i,
      why: "Anyone can send email through your Mailgun account with this key.",
      fix: "Rotate the key in Mailgun and send email from your server." },
    { id: "supabase-secret", name: "Supabase secret key", sev: "critical", re: /\bsb_secret_[A-Za-z0-9_-]{20,}\b/g,
      why: "This key skips every database rule. Anyone who has it can read, change or delete all of your data.",
      fix: "In Supabase (Project Settings, API Keys) delete this secret key, make a new one, and use it only in server code." },
    { id: "huggingface-token", name: "Hugging Face token", sev: "high", re: /\bhf_[A-Za-z]{34}\b/g,
      why: "Anyone can use your Hugging Face account with this token, including private models and paid compute.",
      fix: "Delete the token in Hugging Face (Settings, Access Tokens), make a new one, and keep it on your server." },
    { id: "groq-key", name: "Groq API key", sev: "critical", re: /\bgsk_[A-Za-z0-9]{52}\b/g,
      why: "Anyone can run AI requests on your Groq account and bill with this key.",
      fix: "Delete the key in the Groq console, make a new one, and call Groq only from your server." },
    { id: "replicate-token", name: "Replicate API token", sev: "critical", re: /\br8_[A-Za-z0-9]{37}\b/g,
      why: "Anyone can run paid AI models on your Replicate account with this token.",
      fix: "Delete the token in Replicate (Account, API tokens), make a new one, and call Replicate only from your server." },
    // "re_" is short and common, so only count it near the word resend
    { id: "resend-key", name: "Resend API key", sev: "high", re: /\bre_[A-Za-z0-9]{8}_[A-Za-z0-9]{20,}\b/g, near: /resend/i,
      why: "Anyone can send email from your domain through Resend with this key.",
      fix: "Delete the key in Resend (API Keys), make a new one, and send email only from your server." },
    // The same AIza shape is two things. Near Gemini or AI Studio words it is an AI key that bills
    // the owner (gemini-key). Otherwise it is usually a Maps or Firebase browser key, which is meant
    // to be public (google-key). contextFits() below picks between them.
    { id: "google-key", ctx: "google", name: "Google browser key", title: "Google browser key found (check it is restricted)", sev: "low", re: /\bAIza[0-9A-Za-z_-]{35}\b/g,
      why: "Google browser keys are meant to be public, but an unrestricted one can be used by anyone on your bill.",
      fix: "In Google Cloud (APIs, Credentials), restrict this key to your own website and only the APIs it needs." },
    { id: "gemini-key", ctx: "google", name: "Google AI (Gemini) key", sev: "high", re: /\bAIza[0-9A-Za-z_-]{35}\b/g,
      why: "Anyone can run Google AI requests on your account with this key, and the bill is yours.",
      fix: "In Google AI Studio (or Google Cloud, APIs, Credentials) delete this key, make a new one, and call Gemini only from your server." },
    // ---- more key shapes. Each has a fixed prefix or a checksum, so ordinary text stays quiet. ----
    // A Redis link can have an empty user name ("redis://:password@host") and can be rediss:// (TLS).
    { id: "redis-url", link: true, name: "Redis password in a connection link", sev: "critical", re: /\brediss?:\/\/[^\s'"`@/:]*:[^\s'"`@/]{2,}@[^\s'"`/]+/g,
      why: "This link holds a Redis user name and password. Anyone who has it can read, change or wipe the data stored there.",
      fix: "Change the Redis password now in your Redis host's dashboard, and keep the link in a server-only environment variable." },
    // "random" means the part after the prefix must look like random letters and numbers, so a
    // sentence with dashes in it (glpat-notes-for-the-deploy-page) is not taken for a token.
    { id: "gitlab-token", random: true, name: "GitLab token", sev: "critical", re: /\bglpat-(?:[A-Za-z0-9_-]|\.(?=[A-Za-z0-9])){20,100}(?![A-Za-z0-9_-])/g,
      why: "This token can read or change your code on GitLab, and sometimes more, depending on what it was allowed to do.",
      fix: "Revoke it in GitLab (Preferences, Access tokens), make a new one, and keep it only on your server." },
    { id: "npm-token", random: true, name: "npm token", sev: "critical", re: /\bnpm_[A-Za-z0-9]{36}\b/g,
      why: "Anyone with this token can publish packages as you. A bad package then runs on every computer that installs it.",
      fix: "Revoke it at npmjs.com (Access Tokens), make a new one, and keep it only in your build settings, never in files you share." },
    { id: "webhook-secret", random: true, name: "Webhook signing secret", sev: "high", re: /\bwhsec_[A-Za-z0-9+\/]{24,}={0,2}(?![A-Za-z0-9+\/])/g,
      why: "This secret is how your app tells real webhook messages from fake ones. Anyone who has it can send fake payment or order events to your app.",
      fix: "Roll the secret in the service's dashboard (for Stripe: Developers, Webhooks), then put the new one on your server only." },
    { id: "xai-key", random: true, name: "xAI (Grok) API key", sev: "critical", re: /\bxai-[A-Za-z0-9]{70,}(?![A-Za-z0-9_-])/g,
      why: "Anyone can run xAI requests on your account with this key, and you pay for them.",
      fix: "Delete the key in the xAI console, make a new one, and call xAI only from your server." },
    { id: "openrouter-key", random: true, name: "OpenRouter API key", sev: "critical", re: /\bsk-or-v1-[0-9a-f]{64}\b/g,
      why: "Anyone can run AI requests on your OpenRouter account with this key, and you pay for them.",
      fix: "Delete the key in OpenRouter (Keys), make a new one, and call OpenRouter only from your server." },
    // A Bitcoin private key in WIF form, and a BIP32 extended private key. Both end in a checksum,
    // so a base58 string of the right shape counts only when the checksum fits.
    { id: "bitcoin-wif", check: "wif", name: "Bitcoin private key", sev: "critical", re: /\b(?:5[HJK][1-9A-HJ-NP-Za-km-z]{49}|[KL][1-9A-HJ-NP-Za-km-z]{51})\b/g,
      why: "This is the private key for a Bitcoin wallet. Anyone who has it can spend all the coins it controls, and that cannot be undone.",
      fix: "Make a new wallet, move the coins to it now, and stop using this key. Keep keys out of files and chats." },
    { id: "bip32-xprv", check: "xprv", name: "Wallet master private key (xprv)", sev: "critical", re: /\bxprv[1-9A-HJ-NP-Za-km-z]{107}\b/g,
      why: "This key can make every private key in a wallet. Anyone who has it can take everything the wallet holds.",
      fix: "Make a new wallet, move the funds to it now, and stop using this key. Keep keys out of files and chats." },
    // An AWS secret is 40 letters, digits, + and /. That is also the shape of many hashes and tokens,
    // so it counts only with an AWS key ID or the words "aws secret access key" close by. The match
    // starts with the character before the value (or the start of the text); len says how much of
    // the match is the secret.
    { id: "aws-secret", len: 40, name: "AWS secret access key", sev: "critical", re: /(?:^|[^A-Za-z0-9\/+])[A-Za-z0-9\/+]{40}(?![A-Za-z0-9\/+])/gm,
      near: new RegExp(anyCase("aws[_ -]?secret|secret[_ -]?access[_ -]?key") + "|\\b(?:AKIA|ASIA)[0-9A-Z]{16}\\b"),
      why: "Together with its key ID, this secret lets anyone use your Amazon Web Services account, run up your bill or read your data.",
      fix: "Make the key inactive and delete it in AWS (IAM, Security credentials), make a new one, and keep it only on your server." },
  ];

  // How far either side of a match to look for a word like "mailgun", for patterns with near.
  var NEAR_WINDOW = 300;

  // Words that say an AIza key is for Gemini. A Google key with a public-site prefix is not named
  // here, because GOOGLE_API_KEY in NEXT_PUBLIC_ form is how Maps keys are usually written.
  var GEMINI_WORDS = /gemini|generativelanguage|genai|generative[_ -]?ai|google[_ -]?(?:ai[_ -]?)?api[_ -]?key|ai ?studio/i;
  var PUBLIC_NAME = /(?:NEXT_PUBLIC_|VITE_|REACT_APP_|EXPO_PUBLIC_|PUBLIC_)GOOGLE[_ -]?(?:AI[_ -]?)?API[_ -]?KEY/gi;
  // Words that say it is a Maps, Places or Firebase key. On the key's own line they win.
  var MAPS_WORDS = /maps\.googleapis|maps\/api|\bplaces\b|firebase|initmap|google[_ -]?maps|(?:^|[^a-z])maps(?:[^a-z]|$)|map[_ -]?(?:api[_ -]?)?key|google[_ -]?map(?:[^a-z]|$)/i;
  // Right before the key, the singular word "map" is enough ("map key: AIza..."). Anywhere else it
  // is too common (rows.map(...), "map out") to mean a Maps key.
  var MAP_BEFORE = /(?:^|[^a-z])map(?:[^a-z]|$)/i;
  // The key's own line, cut to 200 characters each side. Looked up inside that small slice, so a
  // huge paste with no line breaks never makes each key scan the whole text.
  function lineAround(text, start, end) {
    var lo = Math.max(0, start - 200), seg = text.slice(lo, end + 200), s = start - lo, e = end - lo;
    var a = seg.lastIndexOf("\n", s - 1) + 1, b = seg.indexOf("\n", e);
    return seg.slice(a, b < 0 ? seg.length : b);
  }
  // A key's own name comes first: the 60 characters right before it, on its line. A Gemini word
  // there makes it a Gemini key whatever Maps words sit nearby ("GEMINI_API_KEY=... # maps page"),
  // and a Maps word there makes it a Maps key ("GOOGLE_MAP_API_KEY=..." above a Gemini line).
  // Only when its own name says neither do the words around it decide, and then Maps words on
  // the line win.
  function geminiContext(text, start, end) {
    var pre = text.slice(Math.max(0, start - 60), start);
    pre = pre.slice(pre.lastIndexOf("\n") + 1).replace(PUBLIC_NAME, " ");
    if (GEMINI_WORDS.test(pre)) return true;
    if (MAPS_WORDS.test(pre) || MAP_BEFORE.test(pre)) return false;
    if (MAPS_WORDS.test(lineAround(text, start, end))) return false;
    return GEMINI_WORDS.test(text.slice(Math.max(0, start - 200), end + 100).replace(PUBLIC_NAME, " "));
  }
  // People type slugs like "sk-1234-add-billing-flow" in chat. A real key body mixes upper case,
  // lower case and digits, and is mostly not dashes. Base64url keys can hold a few dashes by chance;
  // slugs are mostly dashes and lower case.
  function randomLooking(val) {
    var body = String(val).replace(/^(?:sk-or-v1-|sk-(?:ant-(?:api|admin)[0-9]+-|ant-|proj-|svcacct-)?|glpat-|npm_|whsec_|xai-)/, "");
    var dashes = body.split("-").length - 1;
    var mix = (/[A-Z]/.test(body) ? 1 : 0) + (/[a-z]/.test(body) ? 1 : 0) + (/[0-9]/.test(body) ? 1 : 0);
    return mix >= 2 && /[A-Z0-9]/.test(body) && dashes * 8 <= body.length;
  }

  // ---- base58 and the two checksums (Bitcoin keys end in 4 bytes of a double SHA-256) ----
  var B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
  function b58bytes(s) {
    var bytes = [0], i, j;
    for (i = 0; i < s.length; i++) {
      var carry = B58.indexOf(s.charAt(i));
      if (carry < 0) return null;
      for (j = 0; j < bytes.length; j++) { carry += bytes[j] * 58; bytes[j] = carry & 255; carry >>= 8; }
      while (carry > 0) { bytes.push(carry & 255); carry >>= 8; }
    }
    for (i = 0; i < s.length && s.charAt(i) === "1"; i++) bytes.push(0);
    return bytes.reverse();
  }
  function checksumFits(b) {
    var n = b.length - 4, h = sha256(sha256(new Uint8Array(b.slice(0, n))));
    for (var i = 0; i < 4; i++) if (h[i] !== b[n + i]) return false;
    return true;
  }
  // ---- Solana keys: proven by math ----
  // A Solana secret key is 64 bytes: a 32-byte seed, then the public key that seed makes. So a
  // 64-byte string whose second half is the public key of its first half is a wallet key, not a
  // signature or a hash (those fail this test). Ed25519, with SHA-512, in BigInt. Only run on the
  // few strings already shaped like a key, so speed does not matter. Returns false where BigInt
  // is missing.
  var HAS_BIG = typeof BigInt === "function";
  var N = HAS_BIG ? function (x) { return BigInt(x); } : null;
  var SHA512_K = null, SHA512_H = null, M64 = null;
  function sha512(bytes) {
    if (!SHA512_K) {
      M64 = (N(1) << N(64)) - N(1);
      SHA512_K = ("428a2f98d728ae22 7137449123ef65cd b5c0fbcfec4d3b2f e9b5dba58189dbbc 3956c25bf348b538 59f111f1b605d019 923f82a4af194f9b ab1c5ed5da6d8118 " +
        "d807aa98a3030242 12835b0145706fbe 243185be4ee4b28c 550c7dc3d5ffb4e2 72be5d74f27b896f 80deb1fe3b1696b1 9bdc06a725c71235 c19bf174cf692694 " +
        "e49b69c19ef14ad2 efbe4786384f25e3 0fc19dc68b8cd5b5 240ca1cc77ac9c65 2de92c6f592b0275 4a7484aa6ea6e483 5cb0a9dcbd41fbd4 76f988da831153b5 " +
        "983e5152ee66dfab a831c66d2db43210 b00327c898fb213f bf597fc7beef0ee4 c6e00bf33da88fc2 d5a79147930aa725 06ca6351e003826f 142929670a0e6e70 " +
        "27b70a8546d22ffc 2e1b21385c26c926 4d2c6dfc5ac42aed 53380d139d95b3df 650a73548baf63de 766a0abb3c77b2a8 81c2c92e47edaee6 92722c851482353b " +
        "a2bfe8a14cf10364 a81a664bbc423001 c24b8b70d0f89791 c76c51a30654be30 d192e819d6ef5218 d69906245565a910 f40e35855771202a 106aa07032bbd1b8 " +
        "19a4c116b8d2d0c8 1e376c085141ab53 2748774cdf8eeb99 34b0bcb5e19b48a8 391c0cb3c5c95a63 4ed8aa4ae3418acb 5b9cca4f7763e373 682e6ff3d6b2b8a3 " +
        "748f82ee5defb2fc 78a5636f43172f60 84c87814a1f0ab72 8cc702081a6439ec 90befffa23631e28 a4506cebde82bde9 bef9a3f7b2c67915 c67178f2e372532b " +
        "ca273eceea26619c d186b8c721c0c207 eada7dd6cde0eb1e f57d4f7fee6ed178 06f067aa72176fba 0a637dc5a2c898a6 113f9804bef90dae 1b710b35131c471b " +
        "28db77f523047d84 32caab7b40c72493 3c9ebe0a15c9bebc 431d67c49c100d4c 4cc5d4becb3e42b6 597f299cfc657e2a 5fcb6fab3ad6faec 6c44198c4a475817")
        .split(" ").map(function (h) { return N("0x" + h); });
      SHA512_H = "6a09e667f3bcc908 bb67ae8584caa73b 3c6ef372fe94f82b a54ff53a5f1d36f1 510e527fade682d1 9b05688c2b3e6c1f 1f83d9abfb41bd6b 5be0cd19137e2179"
        .split(" ").map(function (h) { return N("0x" + h); });
    }
    function rotr(x, n) { return ((x >> N(n)) | (x << N(64 - n))) & M64; }
    var len = bytes.length, total = ((len + 17 + 127) >> 7) << 7, m = new Uint8Array(total);
    m.set(bytes); m[len] = 0x80;
    var bits = len * 8;
    for (var bi = 0; bi < 6; bi++) { m[total - 1 - bi] = bits & 255; bits = Math.floor(bits / 256); }
    var h = SHA512_H.slice(), w = new Array(80), i;
    for (var off = 0; off < total; off += 128) {
      for (i = 0; i < 16; i++) {
        var v = N(0);
        for (var k = 0; k < 8; k++) v = (v << N(8)) | N(m[off + i * 8 + k]);
        w[i] = v;
      }
      for (i = 16; i < 80; i++) {
        var s0 = rotr(w[i - 15], 1) ^ rotr(w[i - 15], 8) ^ (w[i - 15] >> N(7));
        var s1 = rotr(w[i - 2], 19) ^ rotr(w[i - 2], 61) ^ (w[i - 2] >> N(6));
        w[i] = (w[i - 16] + s0 + w[i - 7] + s1) & M64;
      }
      var a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
      for (i = 0; i < 80; i++) {
        var S1 = rotr(e, 14) ^ rotr(e, 18) ^ rotr(e, 41);
        var t1 = (hh + S1 + ((e & f) ^ (~e & M64 & g)) + SHA512_K[i] + w[i]) & M64;
        var S0 = rotr(a, 28) ^ rotr(a, 34) ^ rotr(a, 39);
        var t2 = (S0 + ((a & b) ^ (a & c) ^ (b & c))) & M64;
        hh = g; g = f; f = e; e = (d + t1) & M64; d = c; c = b; b = a; a = (t1 + t2) & M64;
      }
      h[0] = (h[0] + a) & M64; h[1] = (h[1] + b) & M64; h[2] = (h[2] + c) & M64; h[3] = (h[3] + d) & M64;
      h[4] = (h[4] + e) & M64; h[5] = (h[5] + f) & M64; h[6] = (h[6] + g) & M64; h[7] = (h[7] + hh) & M64;
    }
    var out = new Uint8Array(64);
    for (i = 0; i < 8; i++) for (var j = 0; j < 8; j++) out[i * 8 + j] = Number((h[i] >> N(56 - j * 8)) & N(255));
    return out;
  }

  var ED = null;
  function edSetup() {
    var P = (N(1) << N(255)) - N(19);
    function mod(a) { var r = a % P; return r < N(0) ? r + P : r; }
    function pow(b, e) { var r = N(1); b = mod(b); while (e > N(0)) { if (e & N(1)) r = (r * b) % P; b = (b * b) % P; e >>= N(1); } return r; }
    function inv(a) { return pow(a, P - N(2)); }
    var D2 = mod(N(2) * mod(N(-121665) * inv(N(121666))));
    var BX = N("15112221349535400772501151409588531511454012693041857206046113283949847762202");
    var BY = N("46316835694926478169428394003475163141307993866256225615783033603165251855960");
    // Points as [X, Y, Z, T] in extended coordinates on -x^2 + y^2 = 1 + d x^2 y^2.
    function add(p, q) {
      var A = mod((p[1] - p[0]) * (q[1] - q[0])), B = mod((p[1] + p[0]) * (q[1] + q[0]));
      var C = mod(p[3] * D2 * q[3]), Dd = mod(p[2] * N(2) * q[2]);
      var E = B - A, F = Dd - C, G = Dd + C, H = B + A;
      return [mod(E * F), mod(G * H), mod(F * G), mod(E * H)];
    }
    ED = { P: P, mod: mod, inv: inv, add: add, B: [BX, BY, N(1), mod(BX * BY)] };
  }
  // The 32-byte public key a 32-byte seed makes.
  function edPublic(seed) {
    if (!ED) edSetup();
    var h = sha512(seed), a = N(0), i;
    h[0] &= 248; h[31] &= 127; h[31] |= 64;
    for (i = 31; i >= 0; i--) a = (a << N(8)) | N(h[i]);
    var R = [N(0), N(1), N(1), N(0)], Q = ED.B;
    while (a > N(0)) { if (a & N(1)) R = ED.add(R, Q); Q = ED.add(Q, Q); a >>= N(1); }
    var zi = ED.inv(R[2]), x = ED.mod(R[0] * zi), y = ED.mod(R[1] * zi), out = new Uint8Array(32);
    for (i = 0; i < 32; i++) { out[i] = Number(y & N(255)); y >>= N(8); }
    if (x & N(1)) out[31] |= 0x80;
    return out;
  }
  // True when these 64 bytes are a Solana secret key: the last 32 are the public key of the first 32.
  function solanaKeyFits(bytes) {
    if (!HAS_BIG || !bytes || bytes.length !== 64) return false;
    var seed = new Uint8Array(32);
    for (var k = 0; k < 32; k++) seed[k] = bytes[k];
    var pub = edPublic(seed);
    for (var i = 0; i < 32; i++) if (pub[i] !== bytes[32 + i]) return false;
    return true;
  }
  // The same test on a base58 string (how Phantom and Solflare export a key).
  function solanaKeyText(s) {
    var b = b58bytes(s);
    return !!b && b.length === 64 && solanaKeyFits(b);
  }

  // WIF: 0x80, 32 key bytes, an optional 0x01 (compressed), then the checksum.
  function wifFits(s) {
    var b = b58bytes(s);
    if (!b || (b.length !== 37 && b.length !== 38) || b[0] !== 0x80) return false;
    if (b.length === 38 && b[33] !== 1) return false;
    return checksumFits(b);
  }
  // BIP32 extended private key: 4 version bytes (0488ADE4), 9 bytes of tree data, 32 chain code bytes,
  // a 0x00 byte, 32 key bytes, then the checksum. 82 bytes in all.
  function xprvFits(s) {
    var b = b58bytes(s);
    if (!b || b.length !== 82 || b[0] !== 0x04 || b[1] !== 0x88 || b[2] !== 0xad || b[3] !== 0xe4 || b[45] !== 0) return false;
    return checksumFits(b);
  }

  // A match can carry a leading character that is not part of the value (p.len says how long the
  // value is, counted from the end). This gives the value and where it starts.
  function span(p, m) {
    var raw = m[0];
    if (!p.len) return { val: raw, start: m.index };
    return { val: raw.slice(raw.length - p.len), start: m.index + raw.length - p.len };
  }

  // The link around text[start, end): the run of characters on each side that is not a space,
  // quote, comma, brace, bracket, "=", "&" or "?". So the link is only what is joined to the
  // value, and a "://" elsewhere on a minified line does not hide it. True when that link holds
  // "://" or starts with "s3:".
  var LINK_BREAK = /[\s"'`,;(){}\[\]<>=&?]/;
  function inUrlToken(text, start, end) {
    var lo = start, hi = end, max = 500;
    while (lo > 0 && start - lo < max && !LINK_BREAK.test(text.charAt(lo - 1))) lo--;
    while (hi < text.length && hi - end < max && !LINK_BREAK.test(text.charAt(hi))) hi++;
    var tok = text.slice(lo, hi);
    return tok.indexOf("://") >= 0 || /^s3:/i.test(tok);
  }

  // Does this pattern apply to the match at text[start, end)? Patterns with near need that word
  // close by. The two Google patterns split one key shape between them. Patterns marked random
  // need a random-looking body, and the Bitcoin ones need a matching checksum.
  function contextFits(p, text, start, end) {
    if (p.len) start = end - p.len;
    if (p.ctx === "google") return geminiContext(text, start, end) === (p.id === "gemini-key");
    var val = p.random || p.check || p.id === "openai-key" || p.id === "anthropic-key" || p.len ? text.slice(start, end) : "";
    // An Anthropic or OpenRouter key also fits the looser OpenAI shape; name it once, by its own service.
    if (p.id === "openai-key" && /^sk-(?:ant|or)-/.test(val)) return false;
    // Slugs and base64 blobs are not keys: the body must look random and not sit inside a longer token.
    if ((p.id === "openai-key" || p.id === "anthropic-key") && (!randomLooking(val) || /[+\/-]/.test(text.charAt(start - 1)))) return false;
    if (p.random && !randomLooking(val)) return false;
    if (p.check === "wif" && !wifFits(val)) return false;
    if (p.check === "xprv" && !xprvFits(val)) return false;
    // A real secret key has upper case, lower case and a digit; hashes and plain words do not.
    if (p.id === "aws-secret" && !(/[A-Z]/.test(val) && /[a-z]/.test(val) && /[0-9]/.test(val))) return false;
    // A 40 character run inside a web address or an S3 path is part of the link, not a secret.
    if (p.id === "aws-secret" && inUrlToken(text, start, end)) return false;
    if (p.near) return p.near.test(text.slice(Math.max(0, start - NEAR_WINDOW), end + NEAR_WINDOW));
    return true;
  }

  // Obvious placeholders in docs and examples are not secrets.
  var PLACEHOLDER = /x{6,}|your[_-]?(?:key|token|password|secret)|placeholder|dummy|0{8,}|<[^>]+>/i;
  // Keys printed in public docs and test kits: the Bitcoin wiki's key, the key for private key 1, the
  // first two BIP32 test vector master keys, the master key of the BIP39 "abandon x11 about" phrase
  // (the third xprv below, which is not a BIP32 test vector), and the Stripe docs webhook secret.
  // Real wallets never use them, so the detector labels them test (and code scanners skip them,
  // like other placeholders). BIP32 vectors 3 and 4 are not listed, so they are found as real keys.
  var EXAMPLE_KEYS = [
    "5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyTJ",
    "5HpHagT65TZzG1PH3CSu63k8DbpvD8s5ip4nEB3kEsreAnchuDf",
    "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn",
    "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi",
    "xprv9s21ZrQH143K31xYSDQpPDxsXRTUcvj2iNHm5NUtrGiGG5e2DtALGdso3pGz6ssrdK4PFmM8NSpSBHNqPqm55Qn3LqFtT2emdEXVYsCzC2U",
    "xprv9s21ZrQH143K3GJpoapnV8SFfukcVBSfeCficPSGfubmSFDxo1kuHnLisriDvSnRRuL2Qrg5ggqHKNVpxR86QEC8w35uxmGoggxtQTPvfUu"];
  var EXAMPLE_WHSEC = /^whsec_(?:1234567890|0123456789|abcdef)/i;
  function isExample(val) { val = String(val); return EXAMPLE_KEYS.indexOf(val) >= 0 || EXAMPLE_WHSEC.test(val); }
  function isPlaceholder(val) { return PLACEHOLDER.test(val) || /EXAMPLE/.test(val) || isExample(val); }

  // What kind of database link this is:
  //   "skip"   the name or password is a variable or a stand-in, so no password leaked
  //   "local"  the host is this computer or a private name such as a Docker service, which
  //            strangers on the internet cannot reach
  //   "real"   anything else
  var STAND_IN = /^(\$\{[^}]*\}|\$[A-Za-z_]\w*|\{\{[^}]*\}\}|%[sv]|<[^>]*>|\[[^\]]*\]|\*{3,})$/;
  var LOCAL_HOST = /^(localhost|127(?:\.\d+){3}|0\.0\.0\.0|\[?::1\]?|host\.docker\.internal)$/i;
  function dbUrlKind(val) {
    var m = /^[a-z+]+:\/\/([^:@/]*):([^@]+)@([^/?#]+)/i.exec(String(val));
    if (!m) return "real";
    var user = m[1], pass = m[2], host = m[3].replace(/:\d+$/, "");
    if (STAND_IN.test(user) || STAND_IN.test(pass)) return "skip";
    if (/^user(name)?$/i.test(user) && /^pass(word)?$/i.test(pass)) return "skip";
    if (LOCAL_HOST.test(host) || !host.includes(".")) return "local";
    return "real";
  }

  // A private key header alone is not a key: docs show the header and code checks for it.
  // It counts only when real key data sits between the BEGIN and END lines.
  function hasKeyBody(text, index) {
    var m = /-----BEGIN [A-Z ]*PRIVATE KEY-----([\s\S]*?)-----END [A-Z ]*PRIVATE KEY-----/.exec(String(text).slice(index, index + 12000));
    if (!m) return false;
    var body = m[1].replace(/\\r|\\n/g, "\n")
      .replace(/^[ \t"']*[A-Za-z][A-Za-z-]*: .*$/gm, "") // old-style headers such as "Proc-Type: 4,ENCRYPTED"
      .replace(/[\s"'`,\\]/g, "");
    return body.length >= 40 && /^[A-Za-z0-9+/=]+$/.test(body);
  }

  function mask(s) {
    s = String(s || "");
    if (s.length <= 12) return s.slice(0, 2) + "\u2026";
    return s.slice(0, 4) + "\u2026" + s.slice(-4);
  }

  // Supabase and similar services hand out JWTs (tokens that start with "eyJ"). The "anon" one
  // is meant to be public; the "service_role" one skips every database rule.
  var JWT_RE = /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g;
  var B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  // Base64 to a string of byte values, without Buffer or atob, so it runs anywhere.
  // Bytes over 127 come out as single characters; the role names we read are plain ASCII.
  function b64bytes(s) {
    s = String(s).replace(/-/g, "+").replace(/_/g, "/").replace(/=+$/, "");
    var out = "", bits = 0, val = 0;
    for (var i = 0; i < s.length; i++) {
      var v = B64.indexOf(s.charAt(i));
      if (v < 0) return null;
      val = (val << 6) | v; bits += 6;
      if (bits >= 8) { bits -= 8; out += String.fromCharCode((val >> bits) & 255); }
    }
    return out;
  }
  function jwtRole(token) {
    try {
      var raw = b64bytes(String(token).split(".")[1]);
      if (raw == null) return null;
      var json = JSON.parse(raw);
      return json && (json.role || (json.app_metadata && json.app_metadata.role)) || null;
    } catch (e) { return null; }
  }

  return { SECRET_PATTERNS: SECRET_PATTERNS, NEAR_WINDOW: NEAR_WINDOW, contextFits: contextFits, isPlaceholder: isPlaceholder, isExample: isExample, mask: mask, JWT_RE: JWT_RE, jwtRole: jwtRole, dbUrlKind: dbUrlKind, hasKeyBody: hasKeyBody, span: span, randomLooking: randomLooking, sha256: sha256, sha512: sha512, solanaKeyFits: solanaKeyFits, solanaKeyText: solanaKeyText };
});
