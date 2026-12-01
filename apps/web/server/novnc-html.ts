import type { IncomingHttpHeaders } from "node:http";
import type { Readable } from "node:stream";

export const MAX_NOVNC_HTML_BYTES = 1024 * 1024;

const NOVNC_PAGES = new Set(["vnc.html", "vnc_lite.html", "embed.html"]);

/** Browser-extension script URLs. Their errors must not replace the screen. */
export const NOVNC_EXTENSION_ERROR = /^[a-z-]+-extension:/;

export function isNovncExtensionError(filename: string) {
  return NOVNC_EXTENSION_ERROR.test(filename);
}

/** Whether an upstream path is a noVNC page, whichever provider serves it. */
export function isNovncPage(path: string) {
  const { pathname } = new URL(path, "http://upstream.invalid");
  return NOVNC_PAGES.has(pathname.slice(pathname.lastIndexOf("/") + 1));
}

/**
 * The proxy sandboxes screen documents without same-origin, so noVNC's settings reads from
 * localStorage throw. Only uncompressed HTML for a noVNC page is rewritten.
 */
export function shouldInjectNovncStorageShim(headers: IncomingHttpHeaders, path: string) {
  if (!isNovncPage(path)) return false;
  const encoding = String(headers["content-encoding"] ?? "")
    .trim()
    .toLowerCase();
  if (encoding && encoding !== "identity") return false;
  const contentType = String(headers["content-type"] ?? "").toLowerCase();
  return contentType.includes("text/html") || contentType.includes("application/xhtml+xml");
}

/**
 * Request a noVNC page in full and uncompressed. Without validators the upstream cannot answer
 * 304, which would let a browser keep a copy cached before the shim existed.
 */
export function novncPageRequestHeaders<T extends Record<string, unknown>>(headers: T) {
  const {
    "if-modified-since": _since,
    "if-none-match": _match,
    ...rest
  } = headers as Record<string, unknown>;
  return { ...rest, "accept-encoding": "identity" } as Omit<
    T,
    "if-modified-since" | "if-none-match"
  > & {
    "accept-encoding": string;
  };
}

/**
 * Headers for a rewritten noVNC page. Capability URLs are reused while their seal is valid, so a
 * cached page would outlive a proxy change; the rewritten page is never stored. A CDN in front of
 * the web service must not rewrite it either: script injection, minification and script loaders
 * break noVNC's module scripts, and `no-transform` is the signal CDNs honour.
 */
export function rewrittenNovncHeaders(headers: IncomingHttpHeaders): IncomingHttpHeaders {
  const {
    "content-length": _length,
    etag: _etag,
    "last-modified": _modified,
    expires: _expires,
    ...rest
  } = headers;
  return { ...rest, "cache-control": "no-store, no-transform" };
}

/**
 * Replace both storages, keep browser extensions from taking the page down, and report the
 * screen's state to the app. Extension content scripts run inside the sandboxed document too;
 * one reading storage throws a SecurityError that noVNC's global error handler would otherwise
 * show in place of the screen. The app cannot see into the frame, so the page posts "loading" as
 * soon as it runs and then follows noVNC's connection classes (which Rakazo's own embed page
 * sets as well) and its status bar.
 */
export function injectNovncStorageShim(
  html: string,
  { viewOnly = false }: { viewOnly?: boolean } = {},
) {
  // The app shows the screen's state itself, and noVNC's status bar names the provider's host.
  // Its side panel only has controls to offer while the user has control.
  const chrome = `<style>#noVNC_status{display:none!important}${
    viewOnly ? "#noVNC_control_bar_anchor{display:none!important}" : ""
  }</style>`;
  const shim = `${chrome}<script>
(() => {
  const memoryStorage = () => {
    const items = new Map();
    return {
      getItem(key) { return items.has(String(key)) ? items.get(String(key)) : null; },
      setItem(key, value) { items.set(String(key), String(value)); },
      removeItem(key) { items.delete(String(key)); },
      clear() { items.clear(); },
    };
  };
  for (const name of ["localStorage", "sessionStorage"]) {
    Object.defineProperty(window, name, { configurable: true, value: memoryStorage() });
  }
  window.addEventListener("error", (event) => {
    if (/${NOVNC_EXTENSION_ERROR.source}/.test(String(event.filename))) event.stopImmediatePropagation();
  }, true);
  // noVNC probes WebCodecs H.264 support while its modules evaluate. On some Android devices
  // VideoDecoder.flush() never returns, so the page never starts. Screens never use H.264.
  try { delete window.VideoDecoder; } catch {}
  // The app cannot look into this sandboxed frame, so tell it how the screen is doing.
  const report = (rakazoScreen, detail) => {
    try {
      window.parent.postMessage(detail ? { rakazoScreen, detail } : { rakazoScreen }, "*");
    } catch {}
    // The mobile app's WebView hears only the state word: no URL and none of the page's text.
    try {
      window.ReactNativeWebView?.postMessage(JSON.stringify({ rakazoScreen }));
    } catch {}
  };
  // A reconnected screen takes the keyboard back when the app asks, and interactive screens can
  // mirror user inputs to the parent during Teach recording without blocking live VNC delivery.
  let teachCapturing = false;
  let teachPressed = null;
  let teachMoveTimer = 0;
  let teachPendingMove = null;
  const teachPoint = (event) => {
    const canvas = canvasOf();
    if (!canvas) return null;
    const rect = canvas.getBoundingClientRect();
    if (!rect.width || !rect.height) return null;
    const w = canvas.width || 1280;
    const h = canvas.height || 800;
    const x = Math.round(Math.min(Math.max(0, ((event.clientX - rect.left) / rect.width) * w), w));
    const y = Math.round(Math.min(Math.max(0, ((event.clientY - rect.top) / rect.height) * h), h));
    return { x, y };
  };
  const postTeach = (rakazoTeachInput) => {
    try {
      window.parent.postMessage({ rakazoTeachInput }, "*");
    } catch {}
  };
  const flushTeachMove = () => {
    teachMoveTimer = 0;
    if (!teachPendingMove) return;
    const move = teachPendingMove;
    teachPendingMove = null;
    postTeach(move);
  };
  const onTeachPointerDown = (event) => {
    const canvas = canvasOf();
    if (!canvas || event.target !== canvas) return;
    const button = event.button === 0 ? "left" : event.button === 2 ? "right" : null;
    if (!button || teachPressed) return;
    const point = teachPoint(event);
    if (!point) return;
    teachPressed = { id: event.pointerId, button };
    postTeach({ kind: "pointer", type: "down", button, x: point.x, y: point.y });
  };
  const onTeachPointerMove = (event) => {
    if (!teachPressed || teachPressed.id !== event.pointerId) return;
    const point = teachPoint(event);
    if (!point) return;
    if (!(event.buttons & (teachPressed.button === "left" ? 1 : 2))) {
      const button = teachPressed.button;
      teachPressed = null;
      if (teachMoveTimer) { clearTimeout(teachMoveTimer); teachMoveTimer = 0; }
      teachPendingMove = null;
      postTeach({ kind: "pointer", type: "up", button, x: point.x, y: point.y });
      return;
    }
    teachPendingMove = { kind: "pointer", type: "move", button: teachPressed.button, x: point.x, y: point.y };
    if (!teachMoveTimer) teachMoveTimer = setTimeout(flushTeachMove, 120);
  };
  const onTeachPointerUp = (event) => {
    if (!teachPressed || teachPressed.id !== event.pointerId) return;
    const button = teachPressed.button;
    teachPressed = null;
    const point = teachPoint(event);
    if (teachMoveTimer) { clearTimeout(teachMoveTimer); teachMoveTimer = 0; }
    if (teachPendingMove && point) {
      teachPendingMove = null;
      postTeach({ kind: "pointer", type: "move", button, x: point.x, y: point.y });
    }
    if (point) postTeach({ kind: "pointer", type: "up", button, x: point.x, y: point.y });
  };
  const onTeachWheel = (event) => {
    const canvas = canvasOf();
    if (!canvas || event.target !== canvas) return;
    const point = teachPoint(event);
    if (!point) return;
    const sideways = Math.abs(event.deltaX) > Math.abs(event.deltaY);
    const delta = sideways ? event.deltaX : event.deltaY;
    const direction = sideways ? (delta < 0 ? "left" : "right") : delta < 0 ? "up" : "down";
    const amount = Math.min(20, Math.max(1, Math.round(Math.abs(delta) / 80) || 1));
    postTeach({ kind: "scroll", direction, amount, x: point.x, y: point.y });
  };
  const onTeachKeyDown = (event) => {
    if (typeof event.key !== "string" || !event.key) return;
    postTeach({
      kind: "key",
      key: event.key,
      metaKey: Boolean(event.metaKey),
      ctrlKey: Boolean(event.ctrlKey),
      altKey: Boolean(event.altKey),
    });
  };
  const setTeachCapture = (active) => {
    if (${viewOnly}) return;
    const next = Boolean(active);
    if (next === teachCapturing) return;
    teachCapturing = next;
    teachPressed = null;
    teachPendingMove = null;
    if (teachMoveTimer) { clearTimeout(teachMoveTimer); teachMoveTimer = 0; }
    const method = next ? "addEventListener" : "removeEventListener";
    if (typeof window[method] !== "function") return;
    window[method]("pointerdown", onTeachPointerDown, true);
    window[method]("pointermove", onTeachPointerMove, true);
    window[method]("pointerup", onTeachPointerUp, true);
    window[method]("pointercancel", onTeachPointerUp, true);
    window[method]("wheel", onTeachWheel, true);
    window[method]("keydown", onTeachKeyDown, true);
    if (next) {
      try { canvasOf()?.focus(); } catch {}
    }
  };
  window.addEventListener("message", (event) => {
    const data = event.data;
    if (
      event.source !== window.parent ||
      !data ||
      typeof data !== "object" ||
      Object.keys(data).length !== 1
    )
      return;
    if (data.rakazoScreenFocus === true) {
      const canvas = canvasOf();
      try {
        canvas?.focus();
      } catch {}
      return;
    }
    if (typeof data.rakazoTeachCapture === "boolean") {
      setTeachCapture(data.rakazoTeachCapture);
    }
  });
  // The mobile app types through window.rakazoComputerKeyboard and treats its presence as "ready".
  // Rakazo's own embed page installs that bridge itself, in the same run that builds the canvas; a
  // stock noVNC page has none, so the app's keys would wait for it forever. This one hands keys to
  // noVNC's canvas, where its keyboard handler sends them. noVNC builds the canvas before it
  // connects and ignores keys until then, so on a page that sets noVNC's connection classes the
  // bridge waits for "connected"; on one that never does it waits for the canvas. It never
  // replaces a bridge the page defined.
  const canvasOf = () => document.querySelector("#screen canvas, #noVNC_container canvas, canvas");
  const KEYS = { Escape: "Escape", Tab: "Tab", Return: "Enter", Backspace: "Backspace", ArrowLeft: "ArrowLeft", ArrowUp: "ArrowUp", ArrowRight: "ArrowRight", ArrowDown: "ArrowDown" };
  const installKeys = (connected, classed) => {
    if (!connected && classed) return;
    if (${viewOnly} || window.__rakazoNativeKeys !== true || window.rakazoComputerKeyboard || !canvasOf()) return;
    const tap = (key, code, control) => {
      const canvas = canvasOf();
      if (!canvas) return;
      const send = (type, name, id) =>
        canvas.dispatchEvent(new window.KeyboardEvent(type, { key: name, code: id, bubbles: true, cancelable: true }));
      if (control) send("keydown", "Control", "ControlLeft");
      send("keydown", key, code);
      send("keyup", key, code);
      if (control) send("keyup", "Control", "ControlLeft");
    };
    const named = (name, control) => {
      const key = KEYS[name];
      if (key) tap(key, key, control);
    };
    window.rakazoComputerKeyboard = {
      run(command) {
        if (!command || typeof command !== "object") return;
        const control = command.control === true;
        if (command.type === "key") named(command.name, control);
        else if (command.type === "backspace") {
          const count = Number(command.count);
          if (Number.isInteger(count) && count > 0) for (let i = 0; i < Math.min(count, 500); i += 1) named("Backspace", false);
        } else if ((command.type === "text" || command.type === "char") && typeof command.text === "string") {
          let pending = control;
          for (const character of command.text) {
            if (character === "\\n" || character === "\\r") named("Return", pending);
            else tap(character, "", pending);
            pending = false;
          }
        }
      },
    };
  };
  let last = "";
  // Pages that never set noVNC's classes (older Rakazo embed images) still build their viewer
  // canvas, which is as far as they can be followed.
  let classed = false;
  const sync = () => {
    const root = document.documentElement;
    const status = document.getElementById("noVNC_status");
    const failure = root.getAttribute("data-rakazo-screen-error");
    const statusError =
      status && status.classList.contains("noVNC_open") && status.classList.contains("noVNC_status_error");
    const connecting =
      root.classList.contains("noVNC_connecting") || root.classList.contains("noVNC_reconnecting");
    const connected = root.classList.contains("noVNC_connected");
    if (connecting || connected) classed = true;
    installKeys(connected, classed);
    const state = connected
      ? "connected"
      : failure !== null || statusError
        ? "failed"
        : connecting
          ? "connecting"
          : classed
            ? last === "connected" || last === "connecting"
              ? "disconnected"
              : ""
            : document.querySelector("#screen canvas")
              ? "connecting"
              : "";
    if (!state || state === last) return;
    last = state;
    report(state, state === "failed" ? failure || String(status?.textContent || "") : undefined);
  };
  const observe = () => {
    sync();
    new MutationObserver(sync).observe(document.documentElement, {
      attributes: true,
      attributeFilter: ["class", "data-rakazo-screen-error"],
      childList: true,
      subtree: true,
    });
  };
  report("loading");
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", observe);
  else observe();
})();
</script>`;
  const renamed = html.replace(
    /<title>\s*Rakazo computer\s*<\/title>/i,
    "<title>Job Bot computer</title>",
  );
  return renamed.includes("<head>")
    ? renamed.replace("<head>", `<head>${shim}`)
    : renamed.replace(/<script\b/i, `${shim}<script`);
}

/** Read a noVNC document with a hard cap, and fail if the upstream ends without `end`. */
export function collectNovncHtml(incoming: Readable, maxBytes: number): Promise<string> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let size = 0;
    let settled = false;
    const fail = (error: Error) => {
      if (settled) return;
      settled = true;
      incoming.destroy();
      reject(error);
    };
    incoming.on("data", (chunk: Buffer | string) => {
      if (settled) return;
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      size += buf.length;
      if (size > maxBytes) {
        fail(new Error(`noVNC document exceeds ${maxBytes} bytes`));
        return;
      }
      chunks.push(buf);
    });
    incoming.on("end", () => {
      if (settled) return;
      settled = true;
      resolve(Buffer.concat(chunks).toString("utf8"));
    });
    incoming.on("error", (error: unknown) => {
      fail(error instanceof Error ? error : new Error("noVNC upstream failed"));
    });
    incoming.on("aborted", () => {
      fail(new Error("noVNC upstream aborted"));
    });
    incoming.on("close", () => {
      if (!settled) fail(new Error("noVNC upstream closed"));
    });
  });
}
