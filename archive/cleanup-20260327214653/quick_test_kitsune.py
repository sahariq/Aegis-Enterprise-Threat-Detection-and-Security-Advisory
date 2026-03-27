"""Quick test to verify Kitsune model loads correctly"""
import sys
sys.path.insert(0, 'backend')
import joblib
from pathlib import Path

# Import the class first
from backend.ids.models.kitsune_model import KitsuneStackedModel

# Inject into __main__ for pickle compatibility
import __main__
__main__.KitsuneStackedModel = KitsuneStackedModel

# Load the model
model_path = Path("artifacts/Kitsune/stacked_kitsune.joblib")
print(f"Loading model from: {model_path}")
print(f"File exists: {model_path.exists()}")

try:
    model = joblib.load(model_path)
    print(f"✅ Model loaded successfully!")
    print(f"   Type: {type(model)}")
    print(f"   Classes: {model.label_encoder.classes_}")
    print(f"   Stage 1 model: {type(model.stage1_model)}")
    print(f"   Stage 2 model: {type(model.stage2_model)}")
except Exception as e:
    print(f"❌ Error loading model: {e}")
    import traceback
    traceback.print_exc()
