import pytest
import asyncio
from backend.chatbot.knowledge_base import get_knowledge_base
from backend.chatbot.llm_provider import get_llm_provider, MockProvider
from backend.chatbot.rag_engine import RAGEngine

class TestKnowledgeBaseBasics:
    def test_initialization(self):
        kb = get_knowledge_base()
        stats = kb.get_collection_stats()
        assert isinstance(stats, dict)
        # The actual keys are: 'security', 'mitre', 'policies', 'ids'
        assert 'security' in stats
        assert stats['security']['collection_name'] == 'security_knowledge'

    def test_add_single_document(self):
        kb = get_knowledge_base()
        result = kb.add_document(
            content="SQL Injection is a security vulnerability.",
            source="test_sql_injection.md",
            collection="security"
        )
        assert result['status'] == 'success'
        assert result['chunks'] >= 1

    def test_retrieve_document(self):
        kb = get_knowledge_base()
        kb.add_document(
            content="SQL Injection vulnerabilities allow database manipulation.",
            source="sql_test.md",
            collection="security"
        )
        results = kb.retrieve(
            query="How do I prevent SQL injection attacks?",
            collection="security",
            top_k=3
        )
        print(f"[DEBUG] Retrieved results: {results}")
        assert len(results) >= 1, f"No results retrieved: {results}"
        assert results[0]['similarity'] > 0.3

@pytest.mark.asyncio
class TestLLMProvider:
    async def test_mock_llm(self):
        llm = get_llm_provider("mock")
        response = await llm.generate(
            query="What is SQL injection?",
            context="SQL Injection is a code injection technique that exploits database vulnerabilities.",
            system_prompt=None
        )
        assert isinstance(response, str)
        assert "MOCK RESPONSE" in response

@pytest.mark.asyncio
class TestRAGEngine:
    async def test_rag_pipeline(self):
        kb = get_knowledge_base()
        llm = MockProvider()
        engine = RAGEngine(knowledge_base=kb, llm_provider=llm)
        kb.clear_collection("security")
        kb.add_document(
            content="XSS (Cross-Site Scripting) allows attackers to inject scripts into web pages. Mitigation includes output encoding and input validation.",
            source="xss_test.md",
            collection="security"
        )
        response = await engine.query(
            user_query="How do I prevent XSS attacks?",
            collections=["security"],
            top_k=3
        )
        print(f"[DEBUG] RAG response: {response}")
        assert hasattr(response, 'answer')
        assert hasattr(response, 'confidence')
        assert hasattr(response, 'sources')
        assert hasattr(response, 'retrieval_stats')
        assert response.confidence >= 0
        assert len(response.sources) >= 1, f"No sources returned: {response.sources}"
