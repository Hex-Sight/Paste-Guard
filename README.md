<p align="center"><img src="assets/hexsight-mark.svg" width="72" alt="HexSight"></p>

<h3 align="center">Paste Guard</h3>
<p align="center">Stops a key before it lands in an AI chat.</p>

<p align="center">
  <a href="https://hexsight.app/guard"><b>Get it</b></a> ·
  <a href="src/manifest.json">Read the manifest</a> ·
  <a href="https://hexsight.app">HexSight</a> ·
  <a href="https://github.com/Hex-Sight/changelog">Changelog</a> ·
  <a href="https://x.com/hexsightapp">X</a>
</p>

<p align="center">
  <img src="assets/badge-version.png" height="28" alt="version 0.2.0">
  <img src="assets/badge-permissions.png" height="28" alt="permissions: none">
  <img src="assets/badge-network-calls.png" height="28" alt="network calls: none">
  <img src="assets/badge-licence.png" height="28" alt="licence: free to use">
</p>

---

AI chats keep what you paste. Paste Guard reads the paste first. If it holds an API key, wallet words, a wallet key, a card number or a US Social Security number, it holds the paste and asks:

- **Don't paste.** Nothing reaches the chat.
- **Paste anyway.** Your call, every time.
- **Paste with it hidden.** The private parts are swapped for placeholders like `[Key 1]` first.

It names the kind of thing it found, never the text. It is a speed bump, not a wall.

#### What it asks for

| | |
|---|---|
| Permissions | None |
| Network calls | None. No background worker either. |
| Runs on | ChatGPT, Claude, Gemini and Perplexity, nowhere else |
| Stores | Nothing |

Every file the browser loads is in [`src`](src). Read [`manifest.json`](src/manifest.json) to check the list above for yourself.

#### Install

1. Download the zip from [hexsight.app/guard](https://hexsight.app/guard), or build it here with `node build.js` (it makes a `dist` folder).
2. In Chrome, Edge or Brave on a computer, open the extensions page and turn on **Developer mode**.
3. Click **Load unpacked** and pick the folder.

#### What it leaves alone

- Single-line boxes, like an API key field in a site's settings. Sites ask for keys there on purpose.
- Card-shaped numbers that sit where an ID would, like after "order", "tracking" or "invoice", or in a column of IDs.
- Anything past the first 2,000,000 characters of a paste.

It catches keys and numbers with set shapes, not everything.

#### Run the tests

```
npm test
```

#### Feedback

Found a key it missed, or a paste it stopped for no reason? [Open an issue](https://github.com/Hex-Sight/paste-guard/issues/new/choose). To report a security problem privately, see [SECURITY.md](SECURITY.md).

#### Licence

Free to use. All rights reserved. See [LICENSE](LICENSE).

<sub>Part of <a href="https://hexsight.app">HexSight</a>, which reads the warning signs for you.</sub>
