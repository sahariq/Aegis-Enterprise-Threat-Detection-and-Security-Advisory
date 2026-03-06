import sys
sys.path.append('backend')

from ids.serve.detection_service import DetectionService

print("Testing DetectionService with fixed Kitsune model...")
ds = DetectionService()

print("Loading models...")
ds.load_models()

print("Loading datasets...")
ds.load_datasets()

print("\n" + "="*70)
print("MODELS LOADED:")
print("="*70)
for name, info in ds.models.items():
    classes = info.get('classes', [])
    model_type = info.get('type', 'standard')
    print(f"\n{name.upper()}:")
    print(f"  Type: {model_type}")
    print(f"  Classes: {classes}")

print("\n" + "="*70)
print("TESTING KITSUNE PREDICTIONS:")
print("="*70)

# Test a few predictions from Kitsune
if 'kitsune' in ds.models and 'kitsune' in ds.datasets:
    for i in range(5):
        result = ds.predict_single('kitsune')
        if result:
            print(f"\nPrediction {i+1}:")
            print(f"  True: {result.get('true_label', 'N/A')}")
            print(f"  Predicted: {result.get('pred_label', result.get('predicted_label', 'N/A'))}")
            print(f"  Confidence: {result.get('confidence', 0):.2%}")
            print(f"  Severity: {result.get('severity', 'N/A')}")
            print(f"  Correct: {result.get('is_correct', False)}")
else:
    print("Kitsune model or dataset not loaded!")

print("\n" + "="*70)
print("ATTACK TYPES DETECTABLE:")
print("="*70)

all_attack_types = set()
for model_name, model_info in ds.models.items():
    classes = model_info.get('classes', [])
    for cls in classes:
        if 'benign' not in cls.lower() and 'nondoh' not in cls.lower():
            all_attack_types.add(cls)

print(f"\nTotal unique attack types: {len(all_attack_types)}")
for attack in sorted(all_attack_types):
    print(f"  • {attack}")
