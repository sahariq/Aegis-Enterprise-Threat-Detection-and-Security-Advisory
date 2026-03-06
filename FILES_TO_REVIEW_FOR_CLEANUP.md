# Files to Review for Cleanup

This document lists potentially unnecessary/redundant files in the Aegis project. Review each category and decide what to keep or delete.

---

## 🧪 Test & Debug Files (Root Directory)

**Test Files:**

- [ ] `test_server.py` - Server testing (temporary?)
- [ ] `test_model_predict.py` - Model prediction testing
- [ ] `test_kitsune_predictions.py` - Kitsune-specific testing
- [ ] `test_kitsune_comprehensive.py` - **KEEP** - Comprehensive Kitsune validation (99.97% accuracy proof)
- [ ] `test_exact_split.py` - Data split testing
- [ ] `test_detection_service.py` - DetectionService integration testing
- [ ] `test_all_models.py` - Multi-model testing

**Debug Files:**

- [ ] `debug_features.py` - Feature debugging
- [ ] `debug_100pct_claim.py` - 100% accuracy verification (historical proof)
- [ ] `debug_stage2.py` - Stage 2 debugging
- [ ] `debug_model_internal.py` - Internal model debugging

**Analysis Files:**

- [ ] `analyze_training_data.py` - Training data analysis
- [ ] `check_scaling.py` - Scaling verification (used to find double-scaling bug)
- [ ] `check_training_metrics.py` - Metrics checking
- [ ] `quick_test_kitsune.py` - Quick Kitsune testing

**Demo Files:**

- [ ] `run_bridge_demo.py` - Bridge demo (still needed?)

**Recommendation:** Keep `test_kitsune_comprehensive.py` and `debug_100pct_claim.py` as proof of concept. Delete other test/debug files if no longer needed.

---

## 🗂️ Duplicate/Versioned Model Training Scripts

**Location:** `backend/ids/models/`

### Kitsune Training Scripts (MULTIPLE VERSIONS):

- [ ] `kitsune_train.py` - Original training script
- [ ] `kitsune_train_v2.py` - Version 2
- [ ] `kitsune_train_original.py` - Original backup
- [ ] `kitsune_train_single.py` - Single-stage version
- [ ] `kitsune_train_stacked.py` - Stacked version
- [ ] `kitsune_train_full.py` - **KEEP** - Current production version (99.97% accuracy)

**Recommendation:** Keep ONLY `kitsune_train_full.py` (the working production version). Delete all other kitsune*train*\*.py variants.

### Kitsune Preprocessing:

- [ ] `kitsune_preprocess.py` - Original preprocessing
- [ ] `kitsune_preprocess_v2.py` - **KEEP** - Current version (MinMaxScaler, Z-score outlier removal)

**Recommendation:** Keep only `kitsune_preprocess_v2.py`, delete `kitsune_preprocess.py`.

### Other Model Files:

- [ ] `kitsune_evaluate.py` - Evaluation script (standalone?)
- [ ] `kitsune_model.py` - **KEEP** - Model class definition (required for DetectionService)
- [ ] `algorithm_flowchart.py` - Flowchart generation (utility?)
- [ ] `cnn_lstm.py` - CNN-LSTM model (alternative to XGBoost, still used?)
- [ ] `cnn_lstm_dns.py` - CNN-LSTM for DNS (still used?)
- [ ] `doh_train.py` - DoH training script
- [ ] `doh_model.py` - DoH model class
- [ ] `xgb_baseline.py` - XGBoost baseline training

**Recommendation:** Review if CNN-LSTM models are still in use. If not, consider archiving.

---

## 📊 Data Pipeline Versions

**Location:** `backend/ids/data_pipeline/`

- [ ] `pipeline.py` - Original pipeline
- [ ] `pipeline_v3.py` - Version 3

**Recommendation:** Determine which version is currently in use. Delete the other.

---

## 🗂️ Evaluation Results - Backup Directories

**Location:** `evaluation/results/`

- [ ] `Syn_backup_pre_dedup/` - **DELETE** - Old backup before deduplication
- [ ] `kitsune/` - Old Kitsune results (check if needed)

**Recommendation:** Delete backup directories if current results are validated.

---

## 📁 External Reference Directory (Large)

**Location:** `Kitesune full/Network-Intrusion-Detection-Kitsune-Network-Attack-Dataset-main/`

**Contents:**

- Jupyter notebooks: `categorical_classification_kitsune_updated.ipynb`, `main_classification_kitsune.ipynb`
- PowerPoint: `Network Intrusion Detection - Pattern Rec.pptx`
- Datasets folder
- random-sampled-datasets folder

**Size:** Potentially hundreds of MB to GB

**Recommendation:** **DELETE ENTIRE FOLDER** - This appears to be the original Kitsune research repository that was used as reference. Your preprocessing and models are now integrated into the main project. Archive externally if needed for reference.

---

## 📄 Multiple Startup Scripts (Redundancy)

**Root Directory:**

### Batch Files (.bat):

- [ ] `START_AEGIS.bat`
- [ ] `start-aegis.bat` (duplicate?)
- [ ] `START_AEGIS_WSL.bat`
- [ ] `start-docker.bat`
- [ ] `STOP_AEGIS.bat`

### Shell Scripts (.sh):

- [ ] `start-aegis.sh`
- [ ] `start-aegis-wsl.sh`
- [ ] `start-docker.sh`
- [ ] `_start_backend.sh`
- [ ] `_start_frontend.sh`

**Recommendation:** Consolidate to 1-2 startup scripts. Keep Docker scripts if using containers. Delete redundant WSL scripts if not using WSL.

---

## 📚 Documentation - Potentially Outdated

**Root Directory:**

- [ ] `COMPLETE_PROJECT_HISTORY.md` - Historical log (archive if not updating)
- [ ] `ANALYSIS_NOTEBOOKS.md` - Notebook analysis (still relevant?)
- [ ] `ALGORITHM_DESIGN_FINAL.md` - Algorithm design doc
- [ ] `WSL_SETUP.md` - WSL setup (needed if not using WSL?)
- [ ] `START.md` - Startup instructions
- [ ] `SETUP_AND_STARTUP.md` - Setup instructions (duplicate of START.md?)
- [ ] `MOCK_MODE_IMPLEMENTATION.md` - Mock mode docs
- [ ] `MONGODB_SETUP.md` - MongoDB setup
- [ ] `DOCKER_DEPLOYMENT.md` - Docker deployment
- [ ] `FRONTEND_INTEGRATION.md` - Frontend integration
- [ ] `EVALUATION_GUIDE.md` - Evaluation guide
- [ ] `pentest_module_documentation.md` - Pentest module docs
- [ ] `IDS_PERFORMANCE_METRICS.md` - **KEEP** - Performance metrics summary

**Recommendation:** Consolidate documentation. Keep essential docs (README.md, IDS_PERFORMANCE_METRICS.md, deployment docs). Archive historical documentation.

---

## 🧪 Experiment Logs (Old Research)

**Location:** `backend/ids/experiments/`

- [ ] `dns_unified_stateful_optimized.md`
- [ ] `dns_unified_stateless_optimized.md`
- [ ] `ids_baseline.md`
- [ ] `mitm_arp_baseline.md`
- [ ] `Syn_baseline.md`

**Recommendation:** **DELETE** - These appear to be old experiment logs. Archive externally if needed for paper/thesis.

---

## 📦 Checkpoints Directory

**Location:** `checkpoints/Syn/`

- Contains model training checkpoints

**Recommendation:** Delete if final models are trained and saved in `artifacts/`. Checkpoints are typically temporary.

---

## 🔧 Utility Files (Review Usage)

- [ ] `simulate_flows.py` - Flow simulation (still used?)
- [ ] `live_capture.py` - Live traffic capture (production feature?)
- [ ] `scripts/monitor_download.py` - Download monitoring
- [ ] `scripts/preprocess_all.sh` - Preprocessing script
- [ ] `scripts/train_ids.sh` - Training script
- [ ] `scripts/train_cnn_lstm.sh` - CNN-LSTM training

**Recommendation:** Keep if actively used in workflows. Mark as deprecated if superseded.

---

## 🗃️ Potentially Unused Modules

**Backend Modules:**

- [ ] `backend/unified/` - Contains Node.js server (`server.js`, `package.json`). Is this still used or replaced by FastAPI backend?
- [ ] `backend/app/mock_stream/` - Mock streaming engine (for testing?)
- [ ] `backend/ids/engine/verify_correlation_logic.py` - Verification script (one-time use?)

**Recommendation:** Review if `backend/unified/` Node.js server is still needed or if it's been replaced by the Python FastAPI backend.

---

## 🧹 Other Files to Review

- [ ] `ops/docker-compose.dev.yml` - Duplicate of root docker-compose.dev.yml?
- [ ] `startup.log` - Log file (should be in .gitignore, delete from repo)
- [ ] `package.json` - Root package.json (what does it manage?)
- [ ] `.env.example` - **KEEP** - Example environment config
- [ ] `Makefile` - Build automation (still used?)

---

## ✅ Files to DEFINITELY KEEP

### Core Application:

- `backend/ids/serve/detection_service.py` - Core detection engine
- `backend/ids/serve/app.py` - FastAPI application
- `backend/ids/models/kitsune_model.py` - Model class
- `backend/ids/models/kitsune_train_full.py` - Production training script
- `backend/ids/models/kitsune_preprocess_v2.py` - Production preprocessing
- `backend/ids/models/xgb_baseline.py` - SYN model training
- `backend/ids/models/doh_train.py` - DoH model training

### Evaluation:

- `evaluation/run_all_phases.py` - **KEEP** - Multi-phase evaluation runner
- `evaluation/phase1_dataset_evaluation.py` - Dataset evaluation
- `evaluation/phase2_scenario_evaluation.py` - Scenario testing
- `evaluation/phase3_system_evaluation.py` - System evaluation
- `evaluation/KITSUNE_EVALUATION.md` - Documentation

### Documentation:

- `README.md` - Main readme
- `IDS_PERFORMANCE_METRICS.md` - Performance summary
- `LICENSE` - Project license

### Data:

- `artifacts/` directory - **KEEP ALL** - Trained models
- `datasets/processed/` - **KEEP** - Processed datasets
- `seed/` - **KEEP** - Seed data for database

### Configuration:

- `.env.example`
- `.gitignore`
- `requirements.txt`
- `docker-compose.yml`
- `Dockerfile.backend`

---

## 📊 Summary by Category

| Category                               | Total Files | Recommendation             |
| -------------------------------------- | ----------- | -------------------------- |
| **Root test/debug files**              | 12          | Keep 2, delete 10          |
| **Kitsune training versions**          | 6           | Keep 1, delete 5           |
| **Preprocessing versions**             | 2           | Keep 1, delete 1           |
| **Pipeline versions**                  | 2           | Keep 1, delete 1           |
| **Backup directories**                 | 2           | Delete both                |
| **External reference (Kitesune full)** | 1 folder    | **DELETE** (save ~GB)      |
| **Startup scripts**                    | 11          | Keep 3-4, delete 7-8       |
| **Experiment logs**                    | 5           | Archive/delete all         |
| **Documentation files**                | 13          | Keep 4-5, archive rest     |
| **Checkpoints**                        | 1 folder    | Delete if models finalized |

**Estimated Space Savings:** 1-5 GB (mainly from "Kitesune full" directory)

---

## 🎯 Quick Action Items

### High Priority (Delete Immediately):

1. ✅ `Kitesune full/` - Entire reference folder (~GB of space)
2. ✅ `evaluation/results/Syn_backup_pre_dedup/` - Old backup
3. ✅ `backend/ids/experiments/` - Old experiment logs (5 markdown files)
4. ✅ `checkpoints/` - Training checkpoints (if models are finalized)

### Medium Priority (Review Then Delete):

1. Duplicate Kitsune training scripts (keep only `kitsune_train_full.py`)
2. Old preprocessing script (keep only `kitsune_preprocess_v2.py`)
3. Redundant startup scripts (consolidate)
4. Test/debug files (keep 1-2 for validation)

### Low Priority (Clean Later):

1. Consolidate documentation
2. Review utility scripts usage
3. Check if CNN-LSTM models are still needed
4. Review `backend/unified/` Node.js server

---

**Total Potential Files to Remove:** 50-70 files + 1-2 large directories
**Estimated Cleanup Time:** 30-60 minutes
**Space Savings:** 1-5 GB

---

_Generated: March 6, 2026_
_Project: Aegis Enterprise Threat Detection_
