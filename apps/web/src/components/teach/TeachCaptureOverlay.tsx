import type { TaughtSkill, TeachRecordingEvent } from "@rakazo/contracts";
import { DEFAULT_COMPUTER_SCREEN, mapTeachPointer, teachCaptureKey } from "@rakazo/core";
import type { RefObject } from "react";
import { useEffect, useRef } from "react";
import { rpc } from "../../lib/query/rpc";
import { enqueueTeachComputerInput } from "./teach-computer-input-chain";

// An Escape inside one of these belongs to that popup, not to the demo.
const POPUP_SELECTOR = "[role='dialog'], [role='alertdialog'], [role='menu'], [role='listbox']";

type DirectVncTeachMessage =
  | {
      kind: "pointer";
      type: "down" | "up" | "move";
      button: "left" | "right";
      x: number;
      y: number;
    }
  | {
      kind: "scroll";
      direction: "up" | "down" | "left" | "right";
      amount: number;
      x: number;
      y: number;
    }
  | { kind: "key"; key: string; metaKey?: boolean; ctrlKey?: boolean; altKey?: boolean };

function parseDirectVncTeachMessage(raw: unknown): DirectVncTeachMessage | null {
  if (!raw || typeof raw !== "object") return null;
  const msg = (raw as { rakazoTeachInput?: unknown }).rakazoTeachInput;
  if (!msg || typeof msg !== "object") return null;
  const item = msg as Record<string, unknown>;
  if (item.kind === "pointer") {
    if (
      (item.type === "down" || item.type === "up" || item.type === "move") &&
      (item.button === "left" || item.button === "right") &&
      typeof item.x === "number" &&
      Number.isFinite(item.x) &&
      typeof item.y === "number" &&
      Number.isFinite(item.y)
    ) {
      return { kind: "pointer", type: item.type, button: item.button, x: item.x, y: item.y };
    }
    return null;
  }
  if (item.kind === "scroll") {
    if (
      (item.direction === "up" ||
        item.direction === "down" ||
        item.direction === "left" ||
        item.direction === "right") &&
      typeof item.amount === "number" &&
      Number.isFinite(item.amount) &&
      typeof item.x === "number" &&
      Number.isFinite(item.x) &&
      typeof item.y === "number" &&
      Number.isFinite(item.y)
    ) {
      return {
        kind: "scroll",
        direction: item.direction,
        amount: item.amount,
        x: item.x,
        y: item.y,
      };
    }
    return null;
  }
  if (item.kind === "key" && typeof item.key === "string" && item.key.length > 0) {
    return {
      kind: "key",
      key: item.key,
      metaKey: Boolean(item.metaKey),
      ctrlKey: Boolean(item.ctrlKey),
      altKey: Boolean(item.altKey),
    };
  }
  return null;
}

function toRecordingEvent(input: DirectVncTeachMessage): TeachRecordingEvent | null {
  const at = new Date().toISOString();
  if (input.kind === "pointer") {
    return {
      at,
      kind: "pointer",
      type: input.type,
      button: input.button,
      x: Math.round(input.x),
      y: Math.round(input.y),
    };
  }
  if (input.kind === "scroll") {
    return {
      at,
      kind: "scroll",
      type: input.direction,
      text: String(Math.min(20, Math.max(1, Math.round(input.amount)))),
      x: Math.round(input.x),
      y: Math.round(input.y),
    };
  }
  const key = teachCaptureKey(input.key, {
    metaKey: input.metaKey,
    ctrlKey: input.ctrlKey,
    altKey: input.altKey,
  });
  if (!key) return null;
  return { at, kind: "key", key };
}

export function TeachCaptureOverlay({
  botId,
  skill,
  enabled,
  screenWidth,
  screenHeight,
  directVnc = false,
  screenFrameRef,
}: {
  botId: string;
  skill: TaughtSkill | null;
  enabled: boolean;
  screenWidth?: number;
  screenHeight?: number;
  /**
   * When true, the proxied noVNC iframe stays directly interactive (live WebSocket speed)
   * and mirrors user inputs via postMessage for non-blocking background recording.
   */
  directVnc?: boolean;
  screenFrameRef?: RefObject<HTMLIFrameElement | null>;
}) {
  const rootRef = useRef<HTMLDivElement>(null);
  const width = screenWidth ?? DEFAULT_COMPUTER_SCREEN.width;
  const height = screenHeight ?? DEFAULT_COMPUTER_SCREEN.height;

  // Direct-VNC passive recording mode: live inputs flow over the VNC WebSocket with zero RPC lag,
  // while mirrored events are recorded asynchronously via skills.appendEvent.
  useEffect(() => {
    if (!directVnc || !enabled || !skill || skill.status !== "recording") return;
    const skillId = skill.id;
    const postToggle = (active: boolean) => {
      try {
        screenFrameRef?.current?.contentWindow?.postMessage({ rakazoTeachCapture: active }, "*");
      } catch {
        // Ignore cross-frame timing errors before load completes.
      }
    };
    postToggle(true);
    const frame = screenFrameRef?.current;
    const onFrameLoad = () => postToggle(true);
    frame?.addEventListener("load", onFrameLoad);

    const onMessage = (event: MessageEvent) => {
      const targetWindow = screenFrameRef?.current?.contentWindow;
      if (!targetWindow || event.source !== targetWindow) return;
      if (
        event.data &&
        typeof event.data === "object" &&
        ((event.data as { rakazoScreen?: unknown }).rakazoScreen === "connected" ||
          (event.data as { rakazoScreen?: unknown }).rakazoScreen === "connecting")
      ) {
        postToggle(true);
        return;
      }
      const parsed = parseDirectVncTeachMessage(event.data);
      if (!parsed) return;
      const recorded = toRecordingEvent(parsed);
      if (!recorded) return;
      void enqueueTeachComputerInput(botId, async () => {
        await rpc.skills.appendEvent({ skillId, event: recorded }).catch(() => undefined);
      });
    };

    window.addEventListener("message", onMessage);
    return () => {
      window.removeEventListener("message", onMessage);
      frame?.removeEventListener("load", onFrameLoad);
      postToggle(false);
    };
  }, [botId, directVnc, enabled, screenFrameRef, skill]);

  useEffect(() => {
    if (directVnc || !enabled || !skill || skill.status !== "recording") return;
    const overlay = rootRef.current;
    if (!overlay) return;
    const target: HTMLDivElement = overlay;
    // Input names its recording, so any still queued when it stops never lands in the next one.
    const skillId = skill.id;

    function enqueueInput(task: () => Promise<void>) {
      void enqueueTeachComputerInput(botId, task);
    }

    function pointerAt(event: MouseEvent) {
      return mapTeachPointer(event.clientX, event.clientY, target.getBoundingClientRect(), {
        width,
        height,
      });
    }

    async function sendPointer(
      type: "move" | "down" | "up" | "click",
      x: number,
      y: number,
      button: "left" | "right" = "left",
    ) {
      await rpc.computer.input({
        botId,
        kind: "pointer",
        payload: { x, y, button, type, skillId },
      });
    }

    async function sendKey(key: string) {
      await rpc.computer.input({ botId, kind: "key", payload: { key, skillId } });
    }

    async function sendScroll(
      direction: "up" | "down" | "left" | "right",
      amount: number,
      x: number,
      y: number,
    ) {
      await rpc.computer.input({
        botId,
        kind: "scroll",
        payload: { direction, amount, x, y, skillId },
      });
    }

    // The computer has only left and right buttons, and one mouse: only the pointer that pressed
    // a supported button may move or release it. Middle and side buttons are not captured.
    let pressed: { id: number; button: "left" | "right" } | null = null;

    function onPointerDown(event: PointerEvent) {
      event.preventDefault();
      const button = event.button === 0 ? "left" : event.button === 2 ? "right" : null;
      if (!button || pressed) return;
      pressed = { id: event.pointerId, button };
      target.setPointerCapture(event.pointerId);
      const { x, y } = pointerAt(event);
      enqueueInput(() => sendPointer("down", x, y, button));
    }

    // Each input is one request, one recording write and one sandbox action, so a raw pointer
    // stream would queue faster than it drains. Keep only the newest position and send it once
    // the previous one has landed.
    let pendingMove: { x: number; y: number; button: "left" | "right" } | null = null;
    let moveInFlight = false;

    function pumpMove() {
      if (moveInFlight || !pendingMove) return;
      const move = pendingMove;
      pendingMove = null;
      moveInFlight = true;
      enqueueInput(async () => {
        try {
          await sendPointer("move", move.x, move.y, move.button);
        } finally {
          moveInFlight = false;
          pumpMove();
        }
      });
    }

    function onPointerMove(event: PointerEvent) {
      if (pressed?.id !== event.pointerId) return;
      event.preventDefault();
      // Releasing the pressed button while another stays held fires pointermove, not pointerup.
      if (!(event.buttons & (pressed.button === "left" ? 1 : 2))) {
        release(event);
        return;
      }
      const { x, y } = pointerAt(event);
      pendingMove = { x, y, button: pressed.button };
      pumpMove();
    }

    function onPointerUp(event: PointerEvent) {
      event.preventDefault();
      if (pressed?.id === event.pointerId) release(event);
    }

    function release(event: PointerEvent) {
      if (!pressed) return;
      const { button } = pressed;
      pressed = null;
      if (target.hasPointerCapture(event.pointerId)) target.releasePointerCapture(event.pointerId);
      const { x, y } = pointerAt(event);
      const dragged = pendingMove !== null;
      pendingMove = null;
      // The final position has to reach the sandbox before the release; dropped intermediate
      // moves are fine, a release at a stale position is not.
      if (dragged) enqueueInput(() => sendPointer("move", x, y, button));
      enqueueInput(() => sendPointer("up", x, y, button));
    }

    function onWheel(event: WheelEvent) {
      event.preventDefault();
      // A mostly sideways wheel or trackpad swipe scrolls left or right.
      const sideways = Math.abs(event.deltaX) > Math.abs(event.deltaY);
      const delta = sideways ? event.deltaX : event.deltaY;
      const direction = sideways ? (delta < 0 ? "left" : "right") : delta < 0 ? "up" : "down";
      const amount = Math.min(20, Math.max(1, Math.round(Math.abs(delta) / 80) || 1));
      // The computer scrolls what is under the same point on its screen.
      const { x, y } = pointerAt(event);
      enqueueInput(() => sendScroll(direction, amount, x, y));
    }

    function onKeyDown(event: KeyboardEvent) {
      // Keys aimed at page controls (the Stop teaching button, dialogs) must keep working;
      // only keystrokes with no other target belong to the demo.
      if (
        event.target instanceof HTMLElement &&
        event.target.closest("button, input, textarea, select, a, [contenteditable]")
      ) {
        return;
      }
      if (
        event.key === "Escape" &&
        event.target instanceof HTMLElement &&
        event.target.closest(POPUP_SELECTOR)
      ) {
        return;
      }
      const key = teachCaptureKey(event.key, event);
      if (!key) return;
      event.preventDefault();
      enqueueInput(() => sendKey(key));
    }

    function onContextMenu(event: Event) {
      event.preventDefault();
    }

    target.addEventListener("pointerdown", onPointerDown);
    target.addEventListener("pointermove", onPointerMove);
    target.addEventListener("pointerup", onPointerUp);
    target.addEventListener("pointercancel", onPointerUp);
    target.addEventListener("wheel", onWheel, { passive: false });
    target.addEventListener("contextmenu", onContextMenu);
    // Capture phase, so the overlay marks a recorded key as handled before the page's own
    // handlers run: the computer window closes on an Escape that is not yet prevented.
    window.addEventListener("keydown", onKeyDown, true);
    return () => {
      target.removeEventListener("pointerdown", onPointerDown);
      target.removeEventListener("pointermove", onPointerMove);
      target.removeEventListener("pointerup", onPointerUp);
      target.removeEventListener("pointercancel", onPointerUp);
      target.removeEventListener("wheel", onWheel);
      target.removeEventListener("contextmenu", onContextMenu);
      window.removeEventListener("keydown", onKeyDown, true);
    };
  }, [botId, directVnc, enabled, height, skill, width]);

  if (directVnc || !enabled || !skill || skill.status !== "recording") return null;

  return (
    <div
      ref={rootRef}
      data-testid="teach-capture-overlay"
      role="presentation"
      className="absolute inset-0 z-10 cursor-crosshair bg-transparent"
    />
  );
}
