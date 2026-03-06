import json

with open('artifacts/Kitsune/overfitting_analysis.json') as f:
    data = json.load(f)

print("="*70)
print("STAGE 2 TRAINING METRICS")
print("="*70)

for model_data in data['all_models']:
    if model_data.get('stage') == 'Stage 2':
        print(f"\n{model_data['model']}:")
        print(f"  Train Accuracy: {model_data.get('train_accuracy', 'N/A'):.4f}")
        print(f"  Test Accuracy: {model_data.get('test_accuracy', 'N/A'):.4f}")
        print(f"  Train F1: {model_data.get('train_f1_weighted', 'N/A'):.4f}")
        print(f"  Test F1: {model_data.get('test_f1_weighted', 'N/A'):.4f}")
        print(f"  Overfitting Gap: {model_data.get('overfitting_gap', 'N/A'):.4f}")
