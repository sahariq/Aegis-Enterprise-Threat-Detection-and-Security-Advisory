/**
 * ChatContext — persists chat sessions across navigation.
 * Supports multiple chats, new chat, delete chat.
 */
import React, { createContext, useContext, useState, useEffect, useCallback, ReactNode } from 'react';

export interface ChatMessage {
  id?: string;
  type: 'bot' | 'user';
  content: string;
  timestamp: string;
  suggestions?: string[];
}

export interface ChatSession {
  id: string;
  sessionId: string | null;
  title: string;
  messages: ChatMessage[];
  createdAt: string;
}

const STORAGE_KEY = 'aegis_chat_sessions';
const ACTIVE_KEY  = 'aegis_chat_active';

const WELCOME: ChatMessage = {
  id: 'welcome',
  type: 'bot',
  content: "Hello! I'm Aegis Security Assistant. I can help you with:\n• Threat analysis\n• Security best practices\n• Incident response guidance\n• Compliance recommendations\n\nWhat security concern can I help you with today?",
  timestamp: new Date().toISOString(),
  suggestions: ['DDoS protection', 'Brute force prevention', 'Incident response', 'Compliance checklist'],
};

function genId(): string {
  if (typeof crypto !== 'undefined' && crypto.randomUUID) return crypto.randomUUID();
  return Math.random().toString(36).slice(2) + Date.now().toString(36);
}

function newSession(): ChatSession {
  return {
    id: genId(),
    sessionId: null,
    title: 'New Chat',
    messages: [{ ...WELCOME, timestamp: new Date().toISOString() }],
    createdAt: new Date().toISOString(),
  };
}

function load(): ChatSession[] {
  try {
    const s = localStorage.getItem(STORAGE_KEY);
    if (!s) return [];
    const parsed = JSON.parse(s);
    // Validate it's an array of sessions
    if (!Array.isArray(parsed)) return [];
    return parsed.filter(s => s && typeof s.id === 'string');
  } catch { return []; }
}

function save(sessions: ChatSession[]) {
  try { localStorage.setItem(STORAGE_KEY, JSON.stringify(sessions)); } catch {}
}

interface ChatContextType {
  sessions: ChatSession[];
  activeId: string;
  active: ChatSession;
  messages: ChatMessage[];
  sessionId: string | null;
  setMessages: (msgs: ChatMessage[] | ((prev: ChatMessage[]) => ChatMessage[])) => void;
  setSessionId: (id: string) => void;
  newChat: () => void;
  deleteChat: (id: string) => void;
  switchChat: (id: string) => void;
  clearChat: () => void;
}

const ChatContext = createContext<ChatContextType | undefined>(undefined);

export function ChatProvider({ children }: { children: ReactNode }) {
  const [sessions, setSessions] = useState<ChatSession[]>(() => {
    const loaded = load();
    return loaded.length ? loaded : [newSession()];
  });

  const [activeId, setActiveId] = useState<string>(() => {
    const stored = localStorage.getItem(ACTIVE_KEY);
    const loaded = load();
    if (stored && loaded.find(s => s.id === stored)) return stored;
    return loaded[0]?.id ?? newSession().id;
  });

  // Persist on change
  useEffect(() => { save(sessions); }, [sessions]);
  useEffect(() => { localStorage.setItem(ACTIVE_KEY, activeId); }, [activeId]);

  const active = sessions.find(s => s.id === activeId) ?? sessions[0];

  const updateActive = useCallback((updater: (s: ChatSession) => ChatSession) => {
    setSessions(prev => prev.map(s => s.id === activeId ? updater(s) : s));
  }, [activeId]);

  const setMessages = useCallback((msgs: ChatMessage[] | ((prev: ChatMessage[]) => ChatMessage[])) => {
    updateActive(s => {
      const next = typeof msgs === 'function' ? msgs(s.messages) : msgs;
      // Auto-title from first user message
      const firstUser = next.find(m => m.type === 'user');
      const title = firstUser ? firstUser.content.slice(0, 40) : s.title;
      return { ...s, messages: next.slice(-100), title };
    });
  }, [updateActive]);

  const setSessionId = useCallback((id: string) => {
    updateActive(s => ({ ...s, sessionId: id }));
  }, [updateActive]);

  const newChat = useCallback(() => {
    const s = newSession();
    setSessions(prev => [s, ...prev]);
    setActiveId(s.id);
  }, []);

  const deleteChat = useCallback((id: string) => {
    setSessions(prev => {
      const next = prev.filter(s => s.id !== id);
      if (next.length === 0) {
        const fresh = newSession();
        setActiveId(fresh.id);
        return [fresh];
      }
      if (id === activeId) setActiveId(next[0].id);
      return next;
    });
  }, [activeId]);

  const switchChat = useCallback((id: string) => setActiveId(id), []);

  const clearChat = useCallback(() => {
    updateActive(s => ({ ...s, messages: [{ ...WELCOME, timestamp: new Date().toISOString() }], sessionId: null, title: 'New Chat' }));
  }, [updateActive]);

  return (
    <ChatContext.Provider value={{
      sessions, activeId, active,
      messages: active?.messages ?? [WELCOME],
      sessionId: active?.sessionId ?? null,
      setMessages, setSessionId,
      newChat, deleteChat, switchChat, clearChat,
    }}>
      {children}
    </ChatContext.Provider>
  );
}

export function useChatContext() {
  const ctx = useContext(ChatContext);
  if (!ctx) throw new Error('useChatContext must be used within ChatProvider');
  return ctx;
}
