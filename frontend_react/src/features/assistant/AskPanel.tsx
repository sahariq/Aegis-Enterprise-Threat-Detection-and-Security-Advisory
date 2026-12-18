import { useCallback, useEffect, useRef, useState } from "react";
import { useLocation, useNavigate } from "react-router-dom";
import { onAsk } from "../../lib/ask";
import { Conversation } from "./Conversation";
import { useAssistant } from "./useAssistant";
import "./assistant.css";

export function AskPanel() {
  const assistant = useAssistant();
  const { send } = assistant;
  const [open, setOpen] = useState(false);
  const { pathname } = useLocation();
  const navigate = useNavigate();
  const returnTo = useRef<HTMLElement | null>(null);
  const panel = useRef<HTMLElement>(null);
  const onPage = pathname === "/chatbot";

  const close = useCallback(() => {
    setOpen(false);
    returnTo.current?.focus();
    returnTo.current = null;
  }, []);

  useEffect(() => onAsk((question) => {
    if (question) void send(question);
    if (onPage) {
      if (!question) document.getElementById("asst-page-composer")?.focus();
      return;
    }
    if (!open) returnTo.current = document.activeElement as HTMLElement | null;
    setOpen(true);
  }), [send, onPage, open]);

  useEffect(() => {
    if (open && onPage) setOpen(false);
  }, [open, onPage]);

  useEffect(() => {
    if (!open) return;
    panel.current?.querySelector<HTMLElement>("textarea")?.focus();
    const onKey = (event: KeyboardEvent) => { if (event.key === "Escape") close(); };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, [open, close]);

  if (!open) return null;

  return (
    <aside className="asst-panel" ref={panel} role="complementary" aria-labelledby="asst-panel-title">
      <header className="asst-panel-head">
        <h2 id="asst-panel-title" className="narrow">Ask Aegis</h2>
        <button type="button" className="link-button" onClick={() => { setOpen(false); returnTo.current = null; navigate("/chatbot"); }}>Open in Assistant</button>
        <button type="button" className="link-button" onClick={close}>Close</button>
      </header>
      <Conversation assistant={assistant} level={2} />
    </aside>
  );
}
