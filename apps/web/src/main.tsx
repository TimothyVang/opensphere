import React from "react";
import { createRoot } from "react-dom/client";
import "./styles/tokens.css";
import { App } from "./App";
import { startWebMcp } from "./webmcp";

// Expose the signed-in user's tools to browser agents (WebMCP) when the browser supports it.
startWebMcp();

createRoot(document.getElementById("root")!).render(
  <React.StrictMode>
    <App />
  </React.StrictMode>,
);
