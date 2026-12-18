/**
 * ChatContext keeps saved chats across navigation: several chats, new, switch, delete.
 */
import React, { createContext, useContext, useState, useEffect, useCallback, ReactNode } from 'react';

export interface ChatMessage {
  id?: string;
  type: 'bot' | 'user';
  content: string;
  timestamp: string;
  suggestions?: string[];
  threatLevel?: string;
  references?: string[];
  failed?: boolean;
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

function genId(): string {
  if (typeof crypto !== 'undefined' && crypto.randomUUID) return crypto.randomUUID();
  return Math.random().toString(36).slice(2) + Date.now().toString(36);
}

function newSession(): ChatSession {
  return { id: genId(), sessionId: null, title: 'New chat', messages: [], createdAt: new Date().toISOString() };
}

function load(): ChatSession[] {
  try {
    const s = localStorage.getItem(STORAGE_KEY);
    if (!s) return [];
    const parsed = JSON.parse(s);
    if (!Array.isArray(parsed)) return [];
    return parsed
      .filter(item => item && typeof item.id === 'string')
      .map(item => ({
        ...item,
        messages: Array.isArray(item.messages) ? item.messages.filter((m: ChatMessage) => m && m.id !== 'welcome') : [],
      }));
  } catch { return []; }
}

function save(sessions: ChatSession[]) {
  try { localStorage.setItem(STORAGE_KEY, JSON.stringify(sessions)); } catch {}
}

type MessagesUpdate = ChatMessage[] | ((prev: ChatMessage[]) => ChatMessage[]);

interface ChatContextType {
  sessions: ChatSession[];
  activeId: string;
  active: ChatSession;
  messages: ChatMessage[];
  sessionId: string | null;
  setMessages: (msgs: MessagesUpdate) => void;
  setSessionId: (id: string) => void;
  /** Changes one chat by id, so a late answer never lands in the chat now on screen. */
  updateChat: (chatId: string, updater: (messages: ChatMessage[]) => ChatMessage[]) => void;
  setSessionIdFor: (chatId: string, sessionId: string) => void;
  newChat: () => void;
  deleteChat: (id: string) => void;
  switchChat: (id: string) => void;
  clearChat: () => void;
}

const ChatContext = createContext<ChatContextType | undefined>(undefined);

export function ChatProvider({ children }: { children: ReactNode }) {
  const [initial] = useState(() => {
    const loaded = load();
    const list = loaded.length ? loaded : [newSession()];
    const stored = localStorage.getItem(ACTIVE_KEY);
    return { list, activeId: list.find(s => s.id === stored)?.id ?? list[0].id };
  });
  const [sessions, setSessions] = useState<ChatSession[]>(initial.list);
  const [activeId, setActiveId] = useState<string>(initial.activeId);

  useEffect(() => { save(sessions); }, [sessions]);
  useEffect(() => { localStorage.setItem(ACTIVE_KEY, activeId); }, [activeId]);

  const active = sessions.find(s => s.id === activeId) ?? sessions[0];

  const updateChat = useCallback((chatId: string, updater: (messages: ChatMessage[]) => ChatMessage[]) => {
    setSessions(prev => prev.map(s => {
      if (s.id !== chatId) return s;
      const messages = updater(s.messages).slice(-100);
      const firstUser = messages.find(m => m.type === 'user');
      return { ...s, messages, title: firstUser ? firstUser.content.slice(0, 40) : s.title };
    }));
  }, []);

  const setSessionIdFor = useCallback((chatId: string, sessionId: string) => {
    setSessions(prev => prev.map(s => s.id === chatId ? { ...s, sessionId } : s));
  }, []);

  const setMessages = useCallback((msgs: MessagesUpdate) => {
    updateChat(activeId, prev => typeof msgs === 'function' ? msgs(prev) : msgs);
  }, [activeId, updateChat]);

  const setSessionId = useCallback((id: string) => setSessionIdFor(activeId, id), [activeId, setSessionIdFor]);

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
    setSessions(prev => prev.map(s => s.id === activeId ? { ...s, messages: [], sessionId: null, title: 'New chat' } : s));
  }, [activeId]);

  return (
    <ChatContext.Provider value={{
      sessions, activeId, active,
      messages: active?.messages ?? [],
      sessionId: active?.sessionId ?? null,
      setMessages, setSessionId, updateChat, setSessionIdFor,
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
