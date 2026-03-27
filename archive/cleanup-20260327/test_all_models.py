#!/usr/bin/env python3
"""
AEGIS - Comprehensive Multi-Model IDS Test
Tests ALL models (SYN, DoH, Kitsune) to verify they appear in the IDS dashboard.

This simulates what Phase 2/3 evaluation does - generates realistic traffic from all models.
"""

import sys
import time
import requests
from pathlib import Path
from colorama import init, Fore, Style

init(autoreset=True)

API_URL = "http://127.0.0.1:8000"

def print_header(text):
    """Print formatted header."""
    print("\n" + "="*70)
    print(f"{Fore.CYAN}{Style.BRIGHT}{text}{Style.RESET_ALL}")
    print("="*70)

def print_success(text):
    """Print success message."""
    print(f"{Fore.GREEN}✓{Style.RESET_ALL} {text}")

def print_error(text):
    """Print error message."""
    print(f"{Fore.RED}✗{Style.RESET_ALL} {text}")

def print_info(text):
    """Print info message."""
    print(f"{Fore.YELLOW}ℹ{Style.RESET_ALL} {text}")

def check_backend_health():
    """Check if backend is running."""
    print_header("STEP 1: Checking Backend Health")
    try:
        response = requests.get(f"{API_URL}/api/health", timeout=5)
        if response.status_code == 200:
            data = response.json()
            print_success(f"Backend is healthy - Status: {data.get('status')}")
            print_info(f"   Mode: {data.get('mode')}")
            print_info(f"   Models Loaded: {', '.join(data.get('models_loaded', []))}")
            return True
        else:
            print_error(f"Backend returned status code {response.status_code}")
            return False
    except requests.exceptions.ConnectionError:
        print_error("Backend is not running!")
        print_info("   Start backend with: python -m uvicorn backend.ids.serve.app:app --host 0.0.0.0 --port 8000")
        return False
    except Exception as e:
        print_error(f"Error connecting to backend: {e}")
        return False

def test_model_loading():
    """Verify all models are loaded."""
    print_header("STEP 2: Verifying Model Loading")
    try:
        response = requests.get(f"{API_URL}/api/detection/models", timeout=5)
        if response.status_code == 200:
            models = response.json()
            print_success(f"Found {len(models.get('models', []))} models:")
            for model_name, model_info in models.get('models', {}).items():
                model_type = model_info.get('type', 'unknown')
                classes = model_info.get('classes', [])
                print_info(f"   {model_name}: {model_type} ({len(classes)} classes)")
                if classes:
                    print(f"      Classes: {', '.join(classes[:5])}" + ("..." if len(classes) > 5 else ""))
            return True
        else:
            print_error(f"Failed to get model info: {response.status_code}")
            return False
    except Exception as e:
        print_error(f"Error getting model info: {e}")
        return False

def test_detections_per_model():
    """Test detections from each individual model."""
    print_header("STEP 3: Testing Individual Model Detections")
    
    models_to_test = ['Syn', 'doh', 'kitsune']
    results = {}
    
    for model in models_to_test:
        print(f"\n{Fore.CYAN}Testing {model.upper()} model...{Style.RESET_ALL}")
        try:
            # Request 10 detections from specific model
            response = requests.get(
                f"{API_URL}/api/detection/live",
                params={"n": 10, "attack_type": model},
                timeout=10
            )
            
            if response.status_code == 200:
                data = response.json()
                detections = data.get('detections', [])
                
                # Count attack types
                attack_types = {}
                for det in detections:
                    attack_type = det.get('attack_type') or det.get('model_type', 'Unknown')
                    attack_types[attack_type] = attack_types.get(attack_type, 0) + 1
                
                print_success(f"{model}: Generated {len(detections)} detections")
                for attack_type, count in attack_types.items():
                    print_info(f"   {attack_type}: {count} detections")
                
                results[model] = {
                    'success': True,
                    'count': len(detections),
                    'types': attack_types
                }
            else:
                print_error(f"{model}: HTTP {response.status_code}")
                results[model] = {'success': False}
                
        except Exception as e:
            print_error(f"{model}: {str(e)}")
            results[model] = {'success': False, 'error': str(e)}
        
        time.sleep(0.5)  # Brief pause between requests
    
    return results

def test_mixed_detections():
    """Test mixed detections from all models."""
    print_header("STEP 4: Testing Mixed Multi-Model Detections")
    
    try:
        # Request 50 detections from all models (simulates dashboard load)
        response = requests.get(
            f"{API_URL}/api/detection/live",
            params={"n": 50, "attack_type": "all"},
            timeout=15
        )
        
        if response.status_code == 200:
            data = response.json()
            detections = data.get('detections', [])
            
            # Count by model type
            model_counts = {}
            attack_type_counts = {}
            severity_counts = {}
            
            for det in detections:
                model_type = det.get('model_type', 'Unknown')
                attack_type = det.get('attack_type', 'Unknown')
                severity = det.get('severity', 'unknown')
                
                model_counts[model_type] = model_counts.get(model_type, 0) + 1
                attack_type_counts[attack_type] = attack_type_counts.get(attack_type, 0) + 1
                severity_counts[severity] = severity_counts.get(severity, 0) + 1
            
            print_success(f"Generated {len(detections)} total detections")
            
            print(f"\n{Fore.YELLOW}By Model:{Style.RESET_ALL}")
            for model, count in sorted(model_counts.items()):
                print_info(f"   {model}: {count}")
            
            print(f"\n{Fore.YELLOW}By Attack Type:{Style.RESET_ALL}")
            for attack, count in sorted(attack_type_counts.items(), key=lambda x: -x[1])[:10]:
                print_info(f"   {attack}: {count}")
            
            print(f"\n{Fore.YELLOW}By Severity:{Style.RESET_ALL}")
            for sev, count in sorted(severity_counts.items()):
                print_info(f"   {sev}: {count}")
            
            # Check if all expected models are represented
            expected_models = {'Syn', 'doh', 'kitsune'}
            found_models = set(model_counts.keys())
            
            missing_models = expected_models - found_models
            if missing_models:
                print_error(f"\nMissing models in detections: {', '.join(missing_models)}")
                return False
            else:
                print_success("\n✓ All 3 model types represented in mixed traffic!")
                return True
        else:
            print_error(f"HTTP {response.status_code}")
            return False
            
    except Exception as e:
        print_error(f"Error: {e}")
        return False

def test_kitsune_attack_types():
    """Specifically test Kitsune's 3 attack types are showing."""
    print_header("STEP 5: Verifying Kitsune Multi-Class Attacks")
    
    expected_kitsune_attacks = {'ARP_MitM', 'SSL_Renegotiation', 'OS_Scan'}
    
    try:
        # Request 30 Kitsune detections to ensure we see all attack types
        response = requests.get(
            f"{API_URL}/api/detection/live",
            params={"n": 30, "attack_type": "kitsune"},
            timeout=10
        )
        
        if response.status_code == 200:
            data = response.json()
            detections = data.get('detections', [])
            
            # Extract attack types (should be in label field for Kitsune)
            attack_types_seen = set()
            for det in detections:
                # Try multiple fields to find the actual attack type
                label = det.get('label', '')
                attack_type = det.get('attack_type', '')
                
                # Check if it matches any expected Kitsune attack
                for expected_attack in expected_kitsune_attacks:
                    if expected_attack in label or expected_attack in attack_type:
                        attack_types_seen.add(expected_attack)
            
            print_success(f"Generated {len(detections)} Kitsune detections")
            print(f"\n{Fore.YELLOW}Kitsune Attack Types Found:{Style.RESET_ALL}")
            
            for attack in expected_kitsune_attacks:
                if attack in attack_types_seen:
                    print_success(f"   ✓ {attack}")
                else:
                    print_error(f"   ✗ {attack} NOT FOUND")
            
            if attack_types_seen == expected_kitsune_attacks:
                print_success("\n✓ All 3 Kitsune attack types are working!")
                return True
            else:
                missing = expected_kitsune_attacks - attack_types_seen
                print_error(f"\nMissing Kitsune attacks: {', '.join(missing)}")
                print_info("   This may be due to class distribution in test data")
                return False
        else:
            print_error(f"HTTP {response.status_code}")
            return False
            
    except Exception as e:
        print_error(f"Error: {e}")
        return False

def display_sample_detections():
    """Display sample detections to show what appears in dashboard."""
    print_header("STEP 6: Sample Dashboard View")
    
    try:
        response = requests.get(
            f"{API_URL}/api/detection/live",
            params={"n": 5, "attack_type": "all"},
            timeout=10
        )
        
        if response.status_code == 200:
            data = response.json()
            detections = data.get('detections', [])[:5]
            
            print(f"{Fore.CYAN}What you should see in the IDS Dashboard:{Style.RESET_ALL}\n")
            
            for i, det in enumerate(detections, 1):
                severity = det.get('severity', 'unknown').upper()
                attack_type = det.get('attack_type', 'Unknown')
                src_ip = det.get('src_ip', 'N/A')
                dst_ip = det.get('dst_ip', 'N/A')
                protocol = det.get('protocol', 'N/A')
                confidence = det.get('score', det.get('confidence', 0)) * 100
                
                # Color by severity
                if severity == 'CRITICAL':
                    color = Fore.RED
                elif severity == 'HIGH':
                    color = Fore.LIGHTRED_EX
                elif severity == 'MEDIUM':
                    color = Fore.YELLOW
                else:
                    color = Fore.GREEN
                
                print(f"{color}[{severity:8s}]{Style.RESET_ALL} "
                      f"{attack_type:25s} | "
                      f"{src_ip:15s} → {dst_ip:15s} | "
                      f"{protocol:8s} | "
                      f"Conf: {confidence:5.1f}%")
            
            return True
        else:
            print_error(f"HTTP {response.status_code}")
            return False
            
    except Exception as e:
        print_error(f"Error: {e}")
        return False

def main():
    """Run comprehensive multi-model test."""
    print(f"""
{Fore.CYAN}{Style.BRIGHT}╔═══════════════════════════════════════════════════════════════════╗
║         AEGIS - Multi-Model IDS Comprehensive Test Suite         ║
╚═══════════════════════════════════════════════════════════════════╝{Style.RESET_ALL}

This test verifies that ALL models are working in your IDS:
  • SYN DDoS Detection (CIC-IDS2017)
  • DoH Detection (DNS over HTTPS)
  • Kitsune Multi-Attack Detection:
     - ARP Man-in-the-Middle
     - SSL Renegotiation Attack
     - OS Fingerprint Scan
""")
    
    # Run all tests
    results = []
    
    # Test 1: Backend Health
    health_ok = check_backend_health()
    results.append(("Backend Health", health_ok))
    if not health_ok:
        print_error("\n❌ Backend is not running. Cannot proceed with tests.")
        print_info("Start backend with:\n   python -m uvicorn backend.ids.serve.app:app --host 0.0.0.0 --port 8000")
        return 1
    
    # Test 2: Model Loading
    models_ok = test_model_loading()
    results.append(("Model Loading", models_ok))
    
    # Test 3: Individual Model Tests
    print_info("\nThis may take 10-15 seconds...")
    model_results = test_detections_per_model()
    all_models_ok = all(r.get('success', False) for r in model_results.values())
    results.append(("Individual Models", all_models_ok))
    
    # Test 4: Mixed Traffic
    mixed_ok = test_mixed_detections()
    results.append(("Mixed Multi-Model Traffic", mixed_ok))
    
    # Test 5: Kitsune Specific
    kitsune_ok = test_kitsune_attack_types()
    results.append(("Kitsune Attack Types", kitsune_ok))
    
    # Test 6: Sample Display
    display_ok = display_sample_detections()
    results.append(("Sample Display", display_ok))
    
    # Final Summary
    print_header("TEST SUMMARY")
    
    passed = sum(1 for _, ok in results if ok)
    total = len(results)
    
    for test_name, success in results:
        if success:
            print_success(f"{test_name:35s} PASSED")
        else:
            print_error(f"{test_name:35s} FAILED")
    
    print(f"\n{Fore.CYAN}Results: {passed}/{total} tests passed{Style.RESET_ALL}")
    
    if passed == total:
        print(f"\n{Fore.GREEN}{Style.BRIGHT}✓ ALL TESTS PASSED!{Style.RESET_ALL}")
        print(f"\n{Fore.CYAN}Your IDS is displaying ALL models:{Style.RESET_ALL}")
        print("  ✓ SYN DDoS attacks")
        print("  ✓ DoH (DNS over HTTPS) detection")
        print("  ✓ Kitsune ARP_MitM attacks")
        print("  ✓ Kitsune SSL_Renegotiation attacks")
        print("  ✓ Kitsune OS_Scan attacks")
        print(f"\n{Fore.YELLOW}Open your dashboard to see live detections from all 5 attack types!{Style.RESET_ALL}")
        return 0
    else:
        print(f"\n{Fore.RED}{Style.BRIGHT}✗ SOME TESTS FAILED{Style.RESET_ALL}")
        print("\nCheck the output above for details on which tests failed.")
        return 1

if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print(f"\n\n{Fore.YELLOW}Test interrupted by user{Style.RESET_ALL}")
        sys.exit(130)
