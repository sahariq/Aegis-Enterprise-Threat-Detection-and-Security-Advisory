# backend/chatbot/engine.py
"""
Aegis Chatbot Engine - Phase 5.1
Implements LangChain-based Security Agent with RAG and Tooling.
Focuses on advisory-only guardrails and multi-module integration.
"""
import os
import logging
from typing import List, Dict, Any, Optional
from datetime import datetime

# LangChain imports
from langchain_openai import ChatOpenAI
from langchain_core.prompts import ChatPromptTemplate, MessagesPlaceholder
try:
    from langchain_core.messages import BaseMessage, HumanMessage, AssistantMessage
except Exception:
    # Provide minimal placeholders when langchain_core message classes are unavailable
    class BaseMessage: pass
    class HumanMessage(BaseMessage): pass
    class AssistantMessage(BaseMessage): pass
from langchain_core.tools import tool

# Local imports
from .models import AdvisoryResponse, ThreatLevel, QueryType

# Setup logging
logger = logging.getLogger("aegis.chatbot.engine")

class ChatbotEngine:
    """ LangChain-powered Security Advisory Agent """
    
    def __init__(self, model_name: str = "gpt-4-turbo-preview", temperature: float = 0.1):
        self.api_key = os.getenv("OPENAI_API_KEY")
        self.system_prompt = self._get_system_prompt()
        
        if not self.api_key:
            logger.warning("OPENAI_API_KEY or AEGIS_LLM_URL not found. Engine will run in MOCK mode.")
            self.llm = None
        else:
            self.llm = ChatOpenAI(
                model=model_name,
                temperature=temperature,
                openai_api_key=self.api_key
            )
            
        self.agent_executor = self._initialize_agent() if self.llm else None

    def _get_system_prompt(self) -> str:
        return """You are the Aegis Enterprise Security Assistant, a specialized AI for cybersecurity advisory.
Your goal is to help security analysts understand IDS alerts, Pentest results, and external threats.

STRICT GUARDRAILS:
1. ADVISORY ONLY: You provide guidance, analysis, and recommendations. You NEVER execute commands, modify firewall rules, or block IPs directly.
2. CONTEXT AWARE: Always prefer using the provided IDS and Pentest tools to gather facts before advising.
3. CLEAR EXPLANATIONS: Use the provided MITRE ATT&CK mapping tools to explain techniques.
4. SCOPE: If asked to perform an action (e.g., 'block this IP'), explain that you are an advisory-only assistant and provide the manual steps the analyst should take instead.

Tone: Professional, highly technical, and focused on risk reduction."""

    def _initialize_agent(self):
        """ Initialize the agent with tools and prompt """
        try:
            from langchain.agents import create_openai_functions_agent
        except ImportError:
            # Fallback for different LangChain versions
            try:
                from langchain.agents.openai_functions_agent.base import create_openai_functions_agent
            except ImportError:
                logger.error("Could not import create_openai_functions_agent. Agent will be disabled.")
                return None

        tools = self._get_tools()
        prompt = ChatPromptTemplate.from_messages([
            ("system", self.system_prompt),
            MessagesPlaceholder(variable_name="chat_history"),
            ("human", "{input}"),
            MessagesPlaceholder(variable_name="agent_scratchpad"),
        ])
        
        agent = create_openai_functions_agent(self.llm, tools, prompt)
        try:
            from langchain.agents import AgentExecutor
            return AgentExecutor(agent=agent, tools=tools, verbose=True)
        except Exception:
            # AgentExecutor API not available in this langchain version — disable agent and fallback
            logger.warning("AgentExecutor not available in this LangChain version; running in mock mode.")
            return None

    def _get_tools(self) -> List[Any]:
        
        @tool
        def get_recent_ids_alerts(limit: int = 5) -> str:
            """Fetch the most recent IDS alerts detected by Aegis."""
            # Integration logic will go here in 5.2
            return "Sample Alert: SQL Injection attempt from 192.168.1.50 (Severity: High)"

        @tool
        def get_pentest_summary(target: str = "all") -> str:
            """Get summaries of recent vulnerability scans for a specific target or all assets."""
            return f"Pentest Summary for {target}: 3 Open Ports found. 1 Critical Vulnerability (CVE-2021-41773)."

        @tool
        def check_ip_reputation(ip: str) -> str:
            """Check the reputation of an IP address using external threat intelligence."""
            return f"IP {ip} has a reputation score of 85/100 (Malicious) on AbuseIPDB. Frequently associated with Brute Force attacks."

        return [get_recent_ids_alerts, get_pentest_summary, check_ip_reputation]

    async def chat(self, user_input: str, chat_history: List[BaseMessage] = None) -> AdvisoryResponse:
        """ Process user input and return a structured advisory response """
        chat_history = chat_history or []
        
        if not self.agent_executor:
            # Fallback Mock Logic
            return self._mock_response(user_input)

        try:
            result = await self.agent_executor.ainvoke({
                "input": user_input,
                "chat_history": chat_history
            })
            
            return AdvisoryResponse(
                answer=result["output"],
                confidence=0.95,
                threat_level=ThreatLevel.MEDIUM, # Dynamic in 5.2
                references=["Internal Knowledge Base", "OpenAI GPT-4"],
                recommended_actions=["Review logs for the mentioned IP", "Check firewall configuration"]
            )
        except Exception as e:
            logger.error(f"Agent execution failed: {e}")
            return AdvisoryResponse(
                answer=f"I encountered an error while processing your request: {str(e)}",
                confidence=0.0,
                threat_level=ThreatLevel.INFO
            )

    def _mock_response(self, user_input: str) -> AdvisoryResponse:
        """ Provides a fallback mock response for local testing without LLM keys """
        input_lower = user_input.lower()
        
        if "ids" in input_lower or "alert" in input_lower:
            answer = "Based on the internal IDS logs, I see a spike in SYN Flood attempts targeting our web server. This aligns with MITRE technique T1498 (Endpoint DoS)."
        elif "block" in input_lower:
            answer = "I don't have permission to block IPs directly. However, I recommend you add 192.168.1.100 to your edge firewall blocklist immediately."
        else:
            answer = "I am currently running in offline advisory mode. Please provide your OpenAI API key in the .env file for full agentic capabilities."
            
        return AdvisoryResponse(
            answer=f"[OFFLINE ADVISORY] {answer}",
            confidence=0.8,
            threat_level=ThreatLevel.INFO,
            recommended_actions=["Check .env configuration", "Verify IDS service status"]
        )
