# test_import.py
print("Testing imports...")
try:
    from sentence_transformers import SentenceTransformer
    print("✓ sentence-transformers imported successfully")
    
    # Try to load a small model
    print("Loading model (this may take a minute first time)...")
    model = SentenceTransformer('all-MiniLM-L6-v2')
    print("✓ Model loaded successfully")
    
    # Test encoding
    embedding = model.encode(["test sentence"])
    print(f"✓ Embedding generated, shape: {embedding.shape}")
    
except Exception as e:
    print(f"Error: {e}")