/**
 * FloatingChat — Facebook-style chat bubble in the bottom-right corner.
 * Opens a compact chat window without leaving the current page.
 */
import React, { useState, useRef, useEffect } from 'react';
import { Bot, X, Send, Minimize2 } from 'lucide-react';
import { useChatContext } from '../../context/ChatContext';
import { sendChatMessage, createChatSession } from '../../api/aegisClient';

export function FloatingChat() {
  const [open, setOpen] = useState(false);
  const [input, setInput] = useState('');
  const [loading, setLoading] = useState(false);
  const { messages, sessionId, setMessages, setSessionId } = useChatContext();
  const endRef = useRef<HTMLDivElement>(null);
  const inputRef = useRef<HTMLTextAreaElement>(null);

  useEffect(() => {
    if (open) endRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [messages, open]);

  useEffect(() => {
    if (open) inputRef.current?.focus();
  }, [open]);

  // Ensure session exists
  useEffect(() => {
    if (open && !sessionId) {
      createChatSession().then(s => setSessionId(s.id)).catch(() => {});
    }
  }, [open, sessionId]);

  // Listen for custom event to open chat and pre-fill/send message
  useEffect(() => {
    const handleOpenChat = (e: CustomEvent<{ message: string }>) => {
      setOpen(true);
      if (e.detail?.message) {
        // Pre-fill input and focus it
        setInput(e.detail.message);
        setTimeout(() => inputRef.current?.focus(), 100);
      }
    };
    window.addEventListener('open-floating-chat', handleOpenChat as EventListener);
    return () => window.removeEventListener('open-floating-chat', handleOpenChat as EventListener);
  }, []);

  const send = async () => {
    if (!input.trim() || loading) return;
    const text = input.trim();
    setInput('');
    setLoading(true);

    setMessages(prev => [...prev, { type: 'user', content: text, timestamp: new Date().toISOString() }]);

    try {
      const res = await sendChatMessage(sessionId || '', text);
      const newSid = (window as any).__aegis_new_session_id;
      if (newSid && newSid !== sessionId) { setSessionId(newSid); delete (window as any).__aegis_new_session_id; }
      setMessages(prev => [...prev, {
        type: 'bot',
        content: res.answer,
        timestamp: new Date().toISOString(),
        suggestions: res.recommended_actions?.slice(0, 3),
      }]);
    } catch {
      setMessages(prev => [...prev, { type: 'bot', content: "Sorry, I couldn't connect. Please try again.", timestamp: new Date().toISOString() }]);
    } finally {
      setLoading(false);
    }
  };

  const handleKey = (e: React.KeyboardEvent<HTMLTextAreaElement>) => {
    if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); send(); }
  };

  return (
    <>
      {/* Chat window */}
      {open && (
        <div style={{
          position: 'fixed', bottom: '80px', right: '24px', zIndex: 9999,
          width: '340px', height: '480px',
          background: 'rgba(10, 18, 39, 0.97)',
          border: '1px solid rgba(96, 165, 250, 0.3)',
          borderRadius: '16px',
          boxShadow: '0 8px 40px rgba(0,0,0,0.6)',
          display: 'flex', flexDirection: 'column',
          backdropFilter: 'blur(12px)',
        }}>
          {/* Header */}
          <div style={{
            display: 'flex', alignItems: 'center', justifyContent: 'space-between',
            padding: '12px 16px',
            borderBottom: '1px solid rgba(96,165,250,0.15)',
            borderRadius: '16px 16px 0 0',
            background: 'rgba(96,165,250,0.08)',
          }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
              <div style={{ width: '28px', height: '28px', borderRadius: '50%', background: 'rgba(96,165,250,0.2)', display: 'flex', alignItems: 'center', justifyContent: 'center' }}>
                <Bot size={15} color="#60a5fa" />
              </div>
              <div>
                <div style={{ fontSize: '13px', fontWeight: 600, color: '#e5e7eb' }}>Aegis Assistant</div>
                <div style={{ fontSize: '10px', color: '#4ade80' }}>● Online</div>
              </div>
            </div>
            <button onClick={() => setOpen(false)} style={{ background: 'none', border: 'none', cursor: 'pointer', color: '#6b7280', padding: '4px' }}>
              <X size={16} />
            </button>
          </div>

          {/* Messages */}
          <div style={{ flex: 1, overflowY: 'auto', padding: '12px', display: 'flex', flexDirection: 'column', gap: '8px' }}>
            {messages.map((m, i) => (
              <div key={i} style={{ display: 'flex', justifyContent: m.type === 'user' ? 'flex-end' : 'flex-start' }}>
                <div style={{
                  maxWidth: '80%', padding: '8px 12px', borderRadius: m.type === 'user' ? '12px 12px 2px 12px' : '12px 12px 12px 2px',
                  background: m.type === 'user' ? 'rgba(96,165,250,0.2)' : 'rgba(255,255,255,0.06)',
                  border: `1px solid ${m.type === 'user' ? 'rgba(96,165,250,0.3)' : 'rgba(255,255,255,0.08)'}`,
                  fontSize: '12px', color: '#e5e7eb', lineHeight: 1.5,
                  whiteSpace: 'pre-wrap', wordBreak: 'break-word',
                }}>
                  {m.content}
                </div>
              </div>
            ))}
            {loading && (
              <div style={{ display: 'flex', justifyContent: 'flex-start' }}>
                <div style={{ padding: '8px 12px', borderRadius: '12px 12px 12px 2px', background: 'rgba(255,255,255,0.06)', border: '1px solid rgba(255,255,255,0.08)', fontSize: '12px', color: '#6b7280' }}>
                  Thinking...
                </div>
              </div>
            )}
            <div ref={endRef} />
          </div>

          {/* Input */}
          <div style={{ padding: '10px 12px', borderTop: '1px solid rgba(255,255,255,0.06)', display: 'flex', gap: '8px', alignItems: 'flex-end' }}>
            <textarea
              ref={inputRef}
              value={input}
              onChange={e => setInput(e.target.value)}
              onKeyDown={handleKey}
              placeholder="Ask about a threat..."
              rows={1}
              style={{
                flex: 1, background: 'rgba(255,255,255,0.06)', border: '1px solid rgba(255,255,255,0.1)',
                borderRadius: '10px', padding: '8px 10px', color: '#e5e7eb', fontSize: '12px',
                resize: 'none', outline: 'none', fontFamily: 'inherit', lineHeight: 1.4,
              }}
            />
            <button
              onClick={send}
              disabled={!input.trim() || loading}
              style={{
                width: '32px', height: '32px', borderRadius: '50%', border: 'none', cursor: 'pointer',
                background: input.trim() && !loading ? 'rgba(96,165,250,0.8)' : 'rgba(96,165,250,0.2)',
                display: 'flex', alignItems: 'center', justifyContent: 'center', flexShrink: 0,
                transition: 'background 0.2s',
              }}
            >
              <Send size={13} color={input.trim() && !loading ? '#fff' : '#6b7280'} />
            </button>
          </div>
        </div>
      )}

      {/* Bubble button */}
      <button
        onClick={() => setOpen(o => !o)}
        style={{
          position: 'fixed', bottom: '24px', right: '24px', zIndex: 9999,
          width: '52px', height: '52px', borderRadius: '50%', border: 'none', cursor: 'pointer',
          background: 'linear-gradient(135deg, #3b82f6, #1d4ed8)',
          boxShadow: '0 4px 20px rgba(59,130,246,0.5)',
          display: 'flex', alignItems: 'center', justifyContent: 'center',
          transition: 'transform 0.2s, box-shadow 0.2s',
        }}
        onMouseEnter={e => { (e.currentTarget as HTMLButtonElement).style.transform = 'scale(1.1)'; }}
        onMouseLeave={e => { (e.currentTarget as HTMLButtonElement).style.transform = 'scale(1)'; }}
        title="Ask Aegis Assistant"
      >
        {open ? <X size={20} color="#fff" /> : <Bot size={22} color="#fff" />}
      </button>
    </>
  );
}
