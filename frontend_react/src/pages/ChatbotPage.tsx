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
} from "lucide-react";
import "../index.css";
import { StatusPill } from "../components/common";
import { useSystemStatus } from "../hooks/useSystemStatus";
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
  const [messages, setMessages] = useState<Message[]>(INITIAL_MESSAGES);
  const [inputText, setInputText] = useState("");
  const [isLoading, setIsLoading] = useState(false);
  const [isExpanded, setIsExpanded] = useState(false);
  const [showSuggestions, setShowSuggestions] = useState(true);
  const [sessionId, setSessionId] = useState<string | null>(null);
  
  const { systemStatus } = useSystemStatus();
  const isMockMode = systemStatus?.isMockMode;
  
  const messagesEndRef = useRef<HTMLDivElement>(null);
  const inputRef = useRef<HTMLTextAreaElement>(null);

  // Initialize session
  useEffect(() => {
    const initSession = async () => {
      try {
        const session = await createChatSession();
        setSessionId(session.id);
        if (session.messages && session.messages.length > 0) {
           const mappedMessages: Message[] = session.messages.map((m: ApiChatMessage) => ({
             id: m.id || Math.random().toString(),
             type: m.role === 'assistant' ? 'bot' : 'user',
             content: m.content,
             timestamp: new Date().toISOString(),
           }));
           setMessages(mappedMessages);
        }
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
      "vulnerability_scan": "Recommend vulnerability scanning procedures"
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
    return new Date(timestamp).toLocaleTimeString([], { 
      hour: '2-digit', 
      minute: '2-digit' 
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
              onClick={() => setIsExpanded(!isExpanded)}
              className="ids-icon-btn"
              title={isExpanded ? "Minimize" : "Expand"}
            >
              {isExpanded ? <Minimize2 size={16} /> : <Maximize2 size={16} />}
            </button>
            <button
              type="button"
              onClick={handleClearChat}
              className="ids-icon-btn"
              title="Clear Chat"
            >
              <X size={16} />
            </button>
          </div>
        </div>
      </header>

      <div className={`aegis-chat-container ${isExpanded ? 'aegis-chat-container--expanded' : ''}`}>
        <div className="aegis-chat-sidebar">
          <div className="aegis-card" style={{ height: '100%' }}>
            <div className="aegis-card-header">
              <h2>Quick Actions</h2>
              <p className="aegis-card-subtext">Common security queries</p>
            </div>

            <div className="ids-quick-actions">
              <button onClick={() => handleQuickAction("threat_analysis")} className="ids-quick-action-btn">
                <Shield size={18} />
                <div>
                  <span className="ids-quick-action-title">Threat Analysis</span>
                  <span className="ids-quick-action-desc">Analyze IDS alerts</span>
                </div>
              </button>

              <button onClick={() => handleQuickAction("incident_response")} className="ids-quick-action-btn">
                <AlertTriangle size={18} />
                <div>
                  <span className="ids-quick-action-title">Incident Response</span>
                  <span className="ids-quick-action-desc">Breach response steps</span>
                </div>
              </button>

              <button onClick={() => handleQuickAction("compliance_check")} className="ids-quick-action-btn">
                <FileText size={18} />
                <div>
                  <span className="ids-quick-action-title">Compliance Check</span>
                  <span className="ids-quick-action-desc">NIST CSF, ISO 27001</span>
                </div>
              </button>

              <button onClick={() => handleQuickAction("vulnerability_scan")} className="ids-quick-action-btn">
                <Search size={18} />
                <div>
                  <span className="ids-quick-action-title">Vulnerability Scan</span>
                  <span className="ids-quick-action-desc">Scan procedures</span>
                </div>
              </button>
            </div>

            <div className="ids-chat-info">
              <div className="ids-chat-info-icon"><Sparkles size={14} /></div>
              <p className="ids-chat-info-text">
                Powered by LangChain and threat intelligence.{isMockMode && " Using mock data."}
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