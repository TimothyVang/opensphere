import React, { useEffect, useRef, useState } from "react";
import { Eye, RefreshCw, X } from "lucide-react";
import { OpenConsole, type OpenConsoleInstance } from "@opensphere/console-sdk";
import { requestConsolePreview } from "../consoleTickets";

interface Props {
  vmId: string;
  name: string;
  token: string;
  onClose: () => void;
}

export function FleetPreview({ vmId, name, token, onClose }: Props) {
  const hostRef = useRef<HTMLDivElement>(null);
  const [attempt, setAttempt] = useState(0);
  const [live, setLive] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    const host = hostRef.current;
    if (!host) return;
    host.inert = true;
    const controller = new AbortController();
    let instance: OpenConsoleInstance | undefined;
    let connecting = false;
    let firstFrame = false;
    const fail = (message: string) => {
      if (controller.signal.aborted) return;
      controller.abort();
      clearTimeout(timeout);
      instance?.destroy();
      instance = undefined;
      setLive(false);
      setError(message);
    };
    const timeout = window.setTimeout(() => fail("No frame arrived. Retry to open a new preview."), 20_000);

    requestConsolePreview(vmId, token, controller.signal).then((ticket) => {
      if (controller.signal.aborted) return;
      const url = new URL(ticket.ws_path, window.location.origin);
      if (url.origin !== window.location.origin) throw new Error("The preview ticket points outside this OpenSphere session.");
      url.protocol = window.location.protocol === "https:" ? "wss:" : "ws:";
      instance = OpenConsole.createConsole(host, {
        enableKeyboard: false,
        enableMouse: false,
        onStateChange: (state, detail) => {
          if (state === "connecting") connecting = true;
          if (state === "error" || (connecting && state === "disconnected")) fail(detail || "The preview disconnected.");
        },
        onStats: (stats) => {
          if (firstFrame || stats.framesReceived === 0 || controller.signal.aborted) return;
          firstFrame = true;
          clearTimeout(timeout);
          setLive(true);
        },
      });
      instance.connect(url.href);
    }).catch((reason: unknown) => fail(reason instanceof Error ? reason.message : "Could not open this preview."));

    return () => {
      controller.abort();
      clearTimeout(timeout);
      instance?.destroy();
    };
  }, [vmId, token, attempt]);

  return (
    <figure className="mission-preview">
      <figcaption className="mission-split">
        <div className="mission-name"><strong>{name}</strong><span className="badge neutral"><Eye size={12} aria-hidden="true" /> View only</span></div>
        <button type="button" className="btn" aria-label={`Close preview for ${name}`} onClick={onClose}><X size={14} aria-hidden="true" /></button>
      </figcaption>
      <div className="mission-preview-screen">
        <div className="mission-preview-canvas" ref={hostRef} aria-hidden="true" />
        {!live && <p className="mission-preview-msg" role="status">{error ?? "Waiting for first console frame…"}</p>}
      </div>
      {error && <button type="button" className="btn" onClick={() => {
        setError(null);
        setAttempt((old) => old + 1);
      }}><RefreshCw size={13} aria-hidden="true" /> Retry preview</button>}
    </figure>
  );
}
