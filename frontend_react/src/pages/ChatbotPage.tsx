// src/pages/ChatbotPage.tsx
import React, { useState, useRef, useEffect } from "react";
import {
  Send,
  Bot,
  User,
  Shield,
  AlertTriangle,
  Zap,
  BrainCircuit,
  RefreshCw,
  Copy,
  ThumbsUp,
  ThumbsDown,
  FileText,
  Search,
  MessageSquare,
  Sparkles,
  X,
  Maximize2,
  Minimize2,
  Network,
  Plus,
  Trash2,
  MessageCircle,
} from "lucide-react";
import "../index.css";
import { StatusPill } from "../components/common";
import { useSystemStatus } from "../hooks/useSystemStatus";
import { useChatContext } from "../context/ChatContext";
import {
  createChatSession,
  sendChatMessage,
  AdvisoryResponse as AdvisoryApiResponse,
  ChatMessage as ApiChatMessage
} from "../api/aegisClient";

// Types
interface KnowledgeItem {
  title: string;
  content: string;
  severity: string;
  references: string[];
}

interface Message {
  id?: string;
  type: "bot" | "user";
  content: string;
  timestamp: string;
  suggestions?: string[];
  knowledge?: KnowledgeItem | null;
}

// Initial chat messages
const INITIAL_MESSAGES: Message[] = [
  {
    id: "welcome",
    type: "bot",
    content: "Hello! I'm Aegis Security Assistant. I can help you with:\n• Threat analysis\n• Security best practices\n• Incident response guidance\n• Compliance recommendations\n\nWhat security concern can I help you with today?",
    timestamp: new Date().toISOString(),
    suggestions: ["DDoS protection", "Brute force prevention", "Incident response", "Compliance checklist"]
  }
];

function ChatbotPage() {
  const { messages, sessionId, setMessages, setSessionId, sessions, activeId, newChat, deleteChat, switchChat } = useChatContext();
  const [inputText, setInputText] = useState("");
  const [isLoading, setIsLoading] = useState(false);
  const [isExpanded, setIsExpanded] = useState(false);
  const [showSuggestions, setShowSuggestions] = useState(true);
  
  const { systemStatus } = useSystemStatus();
  const isMockMode = systemStatus?.isMockMode;
  
  const messagesEndRef = useRef<HTMLDivElement>(null);
  const inputRef = useRef<HTMLTextAreaElement>(null);

  // Initialize session — reuse existing if already stored
  useEffect(() => {
    if (sessionId) return; // already have one from localStorage
    const initSession = async () => {
      try {
        const session = await createChatSession();
        setSessionId(session.id);
      } catch (err) {
        console.error("Failed to initialize chat session", err);
      }
    };
    initSession();
  }, []);

  // Auto-scroll to bottom
  useEffect(() => {
    messagesEndRef.current?.scrollIntoView({ behavior: "smooth" });
  }, [messages]);

  // Focus input on load
  useEffect(() => {
    inputRef.current?.focus();
  }, []);

  // Handle sending a message
  const handleSendMessage = async () => {
    if (!inputText.trim() || isLoading) return;

    const userMessage: Message = {
      id: Date.now().toString(),
      type: "user",
      content: inputText,
      timestamp: new Date().toISOString(),
      suggestions: []
    };

    // Add user message
    setMessages(prev => [...prev, userMessage]);
    const currentInput = inputText;
    setInputText("");
    setShowSuggestions(false);
    setIsLoading(true);

    try {
      const response: AdvisoryApiResponse = await sendChatMessage(sessionId || "", currentInput);
      
      // Pick up new session ID if backend auto-created one after expiry
      const newSid = (window as any).__aegis_new_session_id;
      if (newSid && newSid !== sessionId) {
        setSessionId(newSid);
        delete (window as any).__aegis_new_session_id;
      }

      const aiResponse: Message = {
        id: Date.now().toString(),
        type: "bot",
        content: response.answer,
        timestamp: new Date().toISOString(),
        suggestions: response.recommended_actions || [],
        knowledge: response.threat_level ? {
          title: "Advisory Analysis",
          content: `Threat Level: ${response.threat_level}`,
          severity: response.threat_level,
          references: response.references || []
        } : null
      };

      setMessages(prev => [...prev, aiResponse]);
    } catch (err) {
      console.error("Failed to get AI response", err);
      const errorMsg: Message = {
        type: "bot",
        content: "I'm sorry, I'm having trouble connecting to the advisory brain. Please ensure the backend is running and your API keys are configured.",
        timestamp: new Date().toISOString(),
      };
      setMessages(prev => [...prev, errorMsg]);
    } finally {
      setIsLoading(false);
    }
  };

  // Handle suggestion click
  const handleSuggestionClick = (suggestion: string) => {
    setInputText(suggestion);
    inputRef.current?.focus();
  };

  // Handle quick action
  const handleQuickAction = (action: string) => {
    const actionMessages: Record<string, string> = {
      "threat_analysis": "Analyze the latest threats from my IDS logs",
      "incident_response": "Provide incident response steps for a suspected breach",
      "compliance_check": "Check my current setup against NIST CSF compliance",
      "vulnerability_scan": "Recommend vulnerability scanning procedures",
      "pentest_analysis": "Analyze my latest pentest scan results"
    };

    setInputText(actionMessages[action]);
    setTimeout(() => {
      handleSendMessage();
    }, 100);
  };

  // Clear chat
  const handleClearChat = () => {
    setMessages([INITIAL_MESSAGES[0]]);
    setShowSuggestions(true);
  };

  // Copy message
  const handleCopyMessage = (content: string) => {
    navigator.clipboard.writeText(content);
    alert("Copied to clipboard!");
  };

  // Handle key press (Enter to send)
  const handleKeyPress = (e: React.KeyboardEvent<HTMLTextAreaElement>) => {
    if (e.key === 'Enter' && !e.shiftKey) {
      e.preventDefault();
      handleSendMessage();
    }
  };

  // Format timestamp
  const formatTime = (timestamp: string) => {
    return new Date(timestamp).toLocaleTimeString('en-PK', {
      timeZone: 'Asia/Karachi',
      hour: '2-digit',
      minute: '2-digit',
      hour12: true,
    });
  };

  return (
    <div className="aegis-page">
      <header className="aegis-dash-header">
        <div>
          <h1 className="aegis-dash-title">Security Assistant</h1>
          <p className="aegis-dash-subtitle">
            AI-powered security guidance and threat analysis{isMockMode && " (mock)"}
          </p>
        </div>
        <div className="ids-header-right-new">
          <StatusPill />
          <div className="ids-chat-controls">
            <button
              type="button"
              onClick={newChat}
              className="ids-icon-btn"
              title="New Chat"
            >
              <Plus size={16} />
            </button>
            <button
              type="button"
              onClick={() => setIsExpanded(!isExpanded)}
              className="ids-icon-btn"
              title={isExpanded ? "Minimize" : "Expand"}
            >
              {isExpanded ? <Minimize2 size={16} /> : <Maximize2 size={16} />}
            </button>
          </div>
        </div>
      </header>

      <div className={`aegis-chat-container ${isExpanded ? 'aegis-chat-container--expanded' : ''}`}>
        <div className="aegis-chat-sidebar">
          <div className="aegis-card" style={{ height: '100%', display: 'flex', flexDirection: 'column' }}>
            <div className="aegis-card-header" style={{ flexShrink: 0 }}>
              <h2>Chats</h2>
              <button
                type="button"
                onClick={newChat}
                className="ids-icon-btn"
                title="New Chat"
                style={{ display: 'flex', alignItems: 'center', gap: '4px', fontSize: '12px', padding: '4px 8px' }}
              >
                <Plus size={13} /> New
              </button>
            </div>

            {/* Sessions list */}
            <div style={{ flex: 1, overflowY: 'auto', display: 'flex', flexDirection: 'column', gap: '4px', padding: '4px 0' }}>
              {sessions.map(s => (
                <div
                  key={s.id}
                  onClick={() => switchChat(s.id)}
                  style={{
                    display: 'flex', alignItems: 'center', gap: '8px',
                    padding: '8px 10px', borderRadius: '8px', cursor: 'pointer',
                    background: s.id === activeId ? 'rgba(96,165,250,0.12)' : 'transparent',
                    border: `1px solid ${s.id === activeId ? 'rgba(96,165,250,0.3)' : 'transparent'}`,
                    transition: 'all 0.15s',
                  }}
                  onMouseEnter={e => { if (s.id !== activeId) (e.currentTarget as HTMLDivElement).style.background = 'rgba(255,255,255,0.04)'; }}
                  onMouseLeave={e => { if (s.id !== activeId) (e.currentTarget as HTMLDivElement).style.background = 'transparent'; }}
                >
                  <MessageCircle size={13} color={s.id === activeId ? '#60a5fa' : '#6b7280'} style={{ flexShrink: 0 }} />
                  <span style={{ flex: 1, fontSize: '12px', color: s.id === activeId ? '#e5e7eb' : '#9ca3af', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                    {s.title}
                  </span>
                  <button
                    type="button"
                    onClick={e => { e.stopPropagation(); deleteChat(s.id); }}
                    title="Delete chat"
                    style={{ background: 'none', border: 'none', cursor: 'pointer', color: '#6b7280', padding: '2px', flexShrink: 0, opacity: 0.6 }}
                    onMouseEnter={e => (e.currentTarget as HTMLButtonElement).style.color = '#f87171'}
                    onMouseLeave={e => (e.currentTarget as HTMLButtonElement).style.color = '#6b7280'}
                  >
                    <Trash2 size={12} />
                  </button>
                </div>
              ))}
            </div>

            <div className="ids-chat-info" style={{ flexShrink: 0, marginTop: '8px' }}>
              <div className="ids-chat-info-icon"><Sparkles size={14} /></div>
              <p className="ids-chat-info-text">
                Powered by Gemini AI{isMockMode && " (mock)"}
              </p>
            </div>
          </div>
        </div>

        

        <div className="aegis-chat-main">
          <div className="aegis-card" style={{ height: '100%', display: 'flex', flexDirection: 'column' }}>
            <div className="aegis-chat-header">
              <div className="ids-chat-avatar">
                <div className="ids-chat-avatar-bot"><BrainCircuit size={20} /></div>
                <div>
                  <h2>Aegis Assistant</h2>
                  <p className="ids-chat-status">
                    <span className="ids-chat-status-dot ids-chat-status-dot--online" />
                    {isLoading ? "Thinking..." : "Online"}
                  </p>
                </div>
              </div>
            </div>

            <div className="aegis-chat-messages">
              {messages.map((message, idx) => (
                <div key={idx} className={`ids-chat-message ids-chat-message--${message.type}`}>
                  <div className="ids-chat-message-avatar">
                    {message.type === "bot" ? <Bot size={16} /> : <User size={16} />}
                  </div>
                  <div className="ids-chat-message-content">
                    <div className="ids-chat-message-header">
                      <span>{message.type === "bot" ? "Aegis Assistant" : "You"}</span>
                      <span>{formatTime(message.timestamp)}</span>
                    </div>
                    <div className="ids-chat-message-body">{message.content}</div>
                    
                    {message.knowledge && (
                      <div className="ids-knowledge-card">
                        <div className="ids-knowledge-card-header">
                          <Shield size={16} />
                          <h4>{message.knowledge.title}</h4>
                          <SeverityBadge severity={message.knowledge.severity} />
                        </div>
                        <div className="ids-knowledge-card-body">{message.knowledge.content}</div>
                      </div>
                    )}

                    <div className="ids-chat-message-actions">
                      {message.type === "bot" && (
                        <button onClick={() => handleCopyMessage(message.content)} className="ids-chat-action-btn">
                          <Copy size={12} />
                        </button>
                      )}
                    </div>

                    {message.suggestions && message.suggestions.length > 0 && (
                      <div className="ids-chat-suggestions">
                        {message.suggestions.map((suggestion, sIdx) => (
                          <button key={sIdx} onClick={() => handleSuggestionClick(suggestion)} className="ids-chat-suggestion">
                            {suggestion}
                          </button>
                        ))}
                      </div>
                    )}
                  </div>
                </div>
              ))}
              {isLoading && (
                <div className="ids-chat-message ids-chat-message--bot">
                  <div className="ids-chat-typing">
                    <span className="ids-chat-typing-dot" />
                    <span className="ids-chat-typing-dot" />
                    <span className="ids-chat-typing-dot" />
                  </div>
                </div>
              )}
              <div ref={messagesEndRef} />
            </div>

            <div className="aegis-chat-input">
              <textarea
                ref={inputRef}
                value={inputText}
                onChange={(e) => setInputText(e.target.value)}
                onKeyPress={handleKeyPress}
                placeholder="Ask about security threats..."
                className="ids-chat-textarea"
                disabled={isLoading}
              />
              <button onClick={handleSendMessage} disabled={!inputText.trim() || isLoading} className="ids-chat-send-btn">
                {isLoading ? <RefreshCw className="animate-spin" size={18} /> : <Send size={18} />}
              </button>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}

function SeverityBadge({ severity }: { severity: string }) {
  const isCritical = severity.toLowerCase() === 'critical';
  const isHigh = severity.toLowerCase() === 'high';
  return (
    <span className={`ids-severity-badge ids-severity-badge--${severity.toLowerCase()}`} 
          style={{ color: isCritical ? '#fca5a5' : isHigh ? '#fdba74' : '#86efac' }}>
      {severity.toUpperCase()}
    </span>
  );
}

export default ChatbotPage;