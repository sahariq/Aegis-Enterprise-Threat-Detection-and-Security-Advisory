import os
import tempfile

# These tests clear the knowledge base, so keep them away from the real one.
# This has to be set before backend.chatbot.config is imported.
os.environ["AEGIS_DATA_DIR"] = tempfile.mkdtemp(prefix="aegis-test-")
