#!/usr/bin/env python3
"""
Monitor Kaggle download progress and check for completion.
Run this while the download is in progress.
"""

import os
import sys
import time
from pathlib import Path
from datetime import datetime

# Target directories
PROJECT_ROOT = Path(__file__).parent.parent
KITSUNE_RAW = PROJECT_ROOT / "datasets" / "raw" / "kitsune"
EXPECTED_ATTACKS = ["SYN DoS", "ARP MitM", "SSL Renegotiation", "OS Scan"]

def get_folder_size_gb(path):
    """Get folder size in GB."""
    total = 0
    try:
        for entry in os.scandir(path):
            if entry.is_file():
                total += entry.stat().st_size
            elif entry.is_dir():
                total += get_folder_size_gb(entry.path)
    except Exception:
        pass
    return total / (1024 ** 3)

def check_download_status():
    """Check if download is complete."""
    if not KITSUNE_RAW.exists():
        return 0, []
    
    size = get_folder_size_gb(KITSUNE_RAW)
    found_attacks = []
    
    for attack in EXPECTED_ATTACKS:
        attack_path = KITSUNE_RAW / attack
        if attack_path.exists():
            found_attacks.append(attack)
    
    return size, found_attacks

def main():
    print("=" * 60)
    print("📥 Kitsune Dataset Download Monitor")
    print("=" * 60)
    print(f"Target: {KITSUNE_RAW}")
    print(f"Expected size: ~26 GB (uncompressed)")
    print("-" * 60)
    
    prev_size = 0
    
    while True:
        size, attacks = check_download_status()
        timestamp = datetime.now().strftime("%H:%M:%S")
        
        # Calculate download speed
        speed = size - prev_size  # GB per interval
        prev_size = size
        
        # Status
        status = "Downloading..." if size > 0 else "Waiting for data..."
        if len(attacks) == len(EXPECTED_ATTACKS) and size > 20:
            status = "✅ DOWNLOAD COMPLETE!"
        
        print(f"[{timestamp}] {size:.2f} GB downloaded | Speed: {speed*1024:.1f} MB/interval | Attacks found: {len(attacks)}/4 | {status}")
        
        if len(attacks) >= len(EXPECTED_ATTACKS) and size > 20:
            print("\n" + "=" * 60)
            print("✅ ALL REQUIRED ATTACK DATASETS DOWNLOADED!")
            print("=" * 60)
            print("\nFound attacks:")
            for attack in attacks:
                print(f"  ✓ {attack}")
            print("\nYou can now run the training script:")
            print("  python backend/ids/models/kitsune_train.py")
            break
        
        time.sleep(30)  # Check every 30 seconds

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nMonitoring stopped.")
