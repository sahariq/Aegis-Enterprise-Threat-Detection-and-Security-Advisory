import { useCallback, useEffect, useRef, useSyncExternalStore } from "react";
import { createChatSession, sendChatMessage } from "../../api/aegisClient";
import { useChatContext, type ChatMessage } from "../../context/ChatContext";

const FAILURE = "Aegis could not answer this. Check that the server is running, then retry.";

const waiting = new Set<string>();
const listeners = new Set<() => void>();
let snapshot: readonly string[] = [];

function setWaiting(chatId: string, on: boolean) {
  if (on) waiting.add(chatId);
  else waiting.delete(chatId);
  snapshot = [...waiting];
  listeners.forEach((listener) => listener());
}

const subscribe = (listener: () => void) => {
  listeners.add(listener);
  return () => void listeners.delete(listener);
};

const newId = () => `${Date.now().toString(36)}${Math.random().toString(36).slice(2, 6)}`;

export function useAssistant() {
  const chat = useChatContext();
  const latest = useRef(chat);
  useEffect(() => { latest.current = chat; });
  const busy = useSyncExternalStore(subscribe, () => snapshot);

  const send = useCallback(async (question: string, options: { chatId?: string; retry?: boolean } = {}) => {
    const text = question.trim();
    const chatId = options.chatId ?? latest.current.activeId;
    if (!text || waiting.has(chatId)) return;
    const { updateChat, setSessionIdFor } = latest.current;
    const add = (message: ChatMessage) => updateChat(chatId, (messages) => [...messages, message]);

    setWaiting(chatId, true);
    if (!options.retry) add({ id: newId(), type: "user", content: text, timestamp: new Date().toISOString() });
    try {
      let sessionId = latest.current.sessions.find((s) => s.id === chatId)?.sessionId ?? null;
      if (!sessionId) {
        sessionId = (await createChatSession()).id;
        setSessionIdFor(chatId, sessionId);
      }
      delete (window as any).__aegis_new_session_id;
      const answer = await sendChatMessage(sessionId, text);
      const replacement = (window as any).__aegis_new_session_id;
      if (replacement) {
        setSessionIdFor(chatId, replacement);
        delete (window as any).__aegis_new_session_id;
      }
      add({
        id: newId(),
        type: "bot",
        content: answer.answer,
        timestamp: new Date().toISOString(),
        threatLevel: answer.threat_level || undefined,
        references: answer.references ?? [],
        suggestions: answer.recommended_actions ?? [],
      });
    } catch {
      add({ id: newId(), type: "bot", content: FAILURE, timestamp: new Date().toISOString(), failed: true });
    } finally {
      setWaiting(chatId, false);
    }
  }, []);

  const retry = useCallback((failedId: string) => {
    const { activeId, messages, updateChat } = latest.current;
    const index = messages.findIndex((m) => m.id === failedId);
    const question = messages.slice(0, index).reverse().find((m) => m.type === "user");
    if (!question) return;
    updateChat(activeId, (all) => all.filter((m) => m.id !== failedId));
    void send(question.content, { chatId: activeId, retry: true });
  }, [send]);

  return { ...chat, send, retry, sending: busy.includes(chat.activeId) };
}
