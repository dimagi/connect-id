# Card messages (`card-html`)

A card is a message whose attachments make up a small web page, with `index.html` as its entry
point. The CommCare app shows it inside the chat in a sandboxed WebView: it can draw anything and
respond to taps, but it cannot load anything from the network, and it has no access to the app,
other messages or the device. The message's text shows under the card as a caption. Sending:
[sending-messages.md](sending-messages.md), with `format: "card-html"`.

Good fits: a chart the user taps for values (such as a child's growth chart), a short explainer
with expandable sections, a tap-through checklist. Bad fits: anything needing typed input, live
data, links, or state that must last.

## Rules

**Do**

- Set `format` to `"card-html"`, use a fresh UUID as `message_id` (it becomes the card's web
  origin), and attach a file named exactly `index.html`.
- Put everything in the message: at most 10 files, or inline in `index.html`. Refer to other files
  by relative URL equal to their attachment name, such as `fetch("data.json")`.
- Use only these file extensions (the type comes from the extension): `html`, `css`, `js`, `mjs`,
  `json`, `txt`, `svg`, `png`, `jpg`, `jpeg`, `gif`, `webp`, `mp3`, `m4a`, `ogg`, `wav`, `mp4`,
  `webm`, `woff`, `woff2`, `ttf`. Save text as UTF-8 with `<meta charset="utf-8">`.
- Lay out fluidly for widths from 280 to 480 CSS pixels, and let the height come from the content.
- Set your own background and text colours (the page is transparent over a blue bubble) and
  `color-scheme: light`.
- Send a caption that stands on its own, and a `content_legacy_msg` for older apps.

**Do not**

- Load anything from the network (CDNs, web fonts, images by URL, analytics): it fails.
- Depend on typed text, links, `window.open`, dialogs, `localStorage`, location, camera,
  microphone, file pickers, frames, workers or WebRTC. None of them work.
- Use `height: 100%` on `html` or `body`, `vh` units, `position: fixed`, or absolutely positioned
  main content: the app measures the `html` element's height to size the card.
- Rely on anything persisting: the page starts afresh whenever the card reloads (scrolled well out
  of view, opened full screen, the chat reopened). IndexedDB and cookies on the card's own origin
  survive reloads until the user logs out, at best.
- Run long loops or heavy work. A card that hangs takes every card on screen down with it.

Every response carries this Content Security Policy, which the page can tighten but not loosen:

```
default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; media-src 'self' data: blob:; font-src 'self' data:; connect-src 'self'; frame-src 'none'; child-src 'none'; worker-src 'none'; object-src 'none'; form-action 'none'; base-uri 'none'
```

## Size

- Height starts at 128 dp until the page reports one, and is never under 48 dp.
- Inline, a card stops at about 60% of the screen's height; a taller one is cut off with a fade
  and an "Open" button at the bottom right that shows it full screen. Keep what matters in the
  first 400 pixels or so.
- Text follows the user's font size, so leave room for text up to about twice its normal size.

## What the user sees when it cannot be shown

| Situation | Shown |
|---|---|
| CommCare before 2.66.0 | The legacy message |
| Android 7 or older, or a WebView too old for the sandbox | The caption and "This content can't be shown on this device" |
| No `index.html` | The caption and "This content can't be shown" |
| The page crashes its renderer | "This content stopped working" on every card on screen, until the app restarts |
| The page hangs (a script that never finishes) | On Android 10 or later, the same as a crash. On Android 8 and 9, the card freezes, and the other cards on screen with it |

## Template

```html
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Card title</title>
<style>
  :root { color-scheme: light; font: 15px/1.4 system-ui, -apple-system, Roboto, sans-serif; color: #1f2933; }
  body { margin: 0; }
  .card { background: #fff; border-radius: 10px; padding: 12px; }
  button { font: inherit; min-height: 44px; padding: 6px 12px; border-radius: 8px; }
  svg { display: block; width: 100%; height: auto; }
</style>
</head>
<body>
<div class="card">
  <h1>Title</h1>
  <p id="detail">Tap the button.</p>
  <button type="button" id="action">Show more</button>
</div>
<script>
"use strict";
document.getElementById("action").addEventListener("click", () => {
  document.getElementById("detail").textContent = "Here is more. The card grows to fit this text.";
});
</script>
</body>
</html>
```

## Testing

- **In a browser:** serve the folder (`python3 -m http.server` inside it), open `index.html` in
  Chrome's device mode at 320 pixels wide, and add the policy above to the page as
  `<meta http-equiv="Content-Security-Policy" content="...">` while you work. The console should
  show no policy violations, failed loads or errors.
- **On a phone:** send it to a test user and look at it in the chat, full screen, and after
  scrolling it away and back. The CommCare Android repository also has a check that runs a card
  package through the app's real sandbox and reports everything it tried (`CardPackageCheck`, in
  `docs/connect/messaging-cards.md`).
