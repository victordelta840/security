# ShadowTrace Companion Suite — Manual Test & Final Integration Checklist

Use the completely **SAFE** fixtures in `shadowtrace_suite/tests/safe_fixtures/` (regenerable anytime via `python3 -m shadowtrace_suite.tests.generate_safe_fixtures`). None of these files contain real malware.

---

## 1. Automated Verification Commands
- [ ] **Run full pytest suite** (after `pip install -r shadowtrace_suite/requirements.txt`):
  ```bash
  pytest -v shadowtrace_suite/tests
  ```
- [ ] **Run zero-dependency stdlib test suite** (works even without pip packages):
  ```bash
  python3 -m unittest discover -s shadowtrace_suite/tests -v
  ```
- [ ] **Train & export a SHA-256-verified DL model**:
  ```bash
  python3 -m shadowtrace_suite.dl.train --out models --version 1.0.0 --seed 42
  ```

---

## 2. CLI Manual Test Checklist (Headless — No GUI Required)
- [ ] **Status & clean JSON**:
  - Run `python3 -m shadowtrace_suite.cli status --json`
  - Verify stdout parses cleanly with `jq` / `json.loads` (no banners or ANSI codes) and exit code is `0`.
- [ ] **Clean file scan (exit code `0`)**:
  - Run `python3 -m shadowtrace_suite.cli scan shadowtrace_suite/tests/safe_fixtures/clean_sample.js --offline --json`
  - Confirm exit code is `0` and `"threats_found": 0`.
- [ ] **EICAR test detection (exit code `2`)**:
  - Run `python3 -m shadowtrace_suite.cli scan shadowtrace_suite/tests/safe_fixtures/eicar_safe_test.txt --offline --json`
  - Confirm exit code is `2`, `"decision": "BLOCK"`, and `"risk_score": 1.0`.
- [ ] **Corrupted/truncated file detection (exit code `2`)**:
  - Scan `truncated_archive.zip`, `truncated_document.pdf`, `truncated_image.png`, and `malformed_config.json`.
  - Confirm each returns `"corrupted": true` and `"decision": "WARN"`.
- [ ] **Critical OS / App folder protection (exit code `1`)**:
  - Run `python3 -m shadowtrace_suite.cli scan C:\Windows\System32` (Windows) or `scan /etc/passwd` (Linux/macOS).
  - Confirm refusal with exit code `1`.
- [ ] **Quarantine confirmation + reversible restore**:
  - Copy `eicar_safe_test.txt` to a temp folder, run `quarantine add <copy>` *without* `--yes` -> must fail with exit code `1`.
  - Re-run with `--yes` -> original file moves into `.shadowtrace-quarantine/*.stq` + `.meta.json`.
  - Run `quarantine list --json`, then `quarantine restore <q-id>` -> confirm exact byte restoration.
- [ ] **Safe Mode offline operation**:
  - Stop `server.ts` (or pass `--safe-mode`), run `scan` and `chat "status" --safe-mode --json` -> confirms zero crashes and clean Safe Mode messaging.

---

## 3. Desktop GUI & Jarvis Interface Manual Checklist (`PySide6==6.7.2`)
- [ ] **Launch**: `python3 -m shadowtrace_suite.cli gui` (with `server.ts` running on port `3000`).
- [ ] **Non-blocking UI**: Start scanning a large folder and drag/resize the window or switch tabs while scanning — UI stays responsive.
- [ ] **Pause / Resume / Cancel**: Pause a running folder scan, verify progress halts, Resume, then Cancel and confirm clean stop without errors.
- [ ] **Jarvis HUD FPS & Minimize Pause**:
  - Observe smooth concentric ring animation in Protection Home.
  - Minimize the window and verify CPU usage drops to ~0% (QTimer paused via `changeEvent`).
  - Toggle `"Jarvis HUD Animations"` checkbox off -> HUD renders statically.
- [ ] **Confirmation-guarded Quarantine & Restore**:
  - Scan `safe_fixtures/`, select `eicar_safe_test.txt`, click `Quarantine Selected` -> confirm `QMessageBox.question` dialog appears before moving.
  - Open `Quarantine Vault`, click `Restore Selected File` -> confirm SHA-256 verified restoration.
- [ ] **Jarvis AI Console**:
  - Ask an English or Hinglish security question -> verify token streaming, `Stop` interruption button, and safe rendering (test typing `<b>test</b>` to verify HTML escaping).
- [ ] **Corrupt config recovery**:
  - Put `{ broken` in `shadowtrace_config.json`, relaunch GUI -> confirm backup file created, defaults restored, and amber recovery banner shown.
- [ ] **Clean shutdown**:
  - Close the window mid-scan or mid-AI-stream -> verify zero hanging Python processes and clean `"ShadowTrace runtime shut down cleanly."` entry in `logs/shadowtrace.log`.

---

## 4. Voice Engine & TTS Manual Checklist (`SpeechRecognition==3.10.4`, `pyttsx3==2.90`)
- [ ] **Missing microphone resilience**: Unplug/disable microphone and start listener -> verify `MICROPHONE_UNAVAILABLE` event and graceful text-only continuation (no crash).
- [ ] **Silence timeout**: Start listening and stay silent for 6s -> verify `SILENCE_TIMEOUT` handled cleanly.
- [ ] **Unclear speech / background noise**: Mumble or play loud background audio -> verify `UNCLEAR_SPEECH` prompt.
- [ ] **Low-confidence `"Did you mean...?"`**: Speak ambiguously or test `parser.parse("quick scan", asr_confidence=0.35)` -> verify clarification prompt instead of blind execution.
- [ ] **Conflicting & repeated commands**:
  - Speak `"start scan and cancel scan"` -> verify `CONFLICT` refusal.
  - Speak `"show status"` twice within 2 seconds -> verify second call is debounced (`DUPLICATE_IGNORED`).
- [ ] **Non-overlapping, interruptible TTS**:
  - Queue two long responses -> confirm second waits until first finishes.
  - Trigger `"stop speaking"` / `tts.interrupt()` mid-sentence -> confirm immediate interruption.

---

## 5. Final Integration Wiring Notes (Preserving Rule A Zero-Regressions)
- All existing ShadowTrace TypeScript/React/Express files (`server.ts`, `src/**`, `package.json`) remain untouched.
- Phases 1–7 live self-contained under `shadowtrace_suite/`:
  - **Bootstrap**: `shadowtrace_suite.create_runtime()`
  - **Adapters**: `ScannerAdapter`, `ProtectionAdapter`, `ChatbotAdapter`
  - **Security Levels**: `SecurityLevelManager` + `compute_composite_risk_score`
  - **Deep Learning**: `ShadowTraceDLInference` + `train_and_export_model`
  - **Voice**: `VoiceController` + `CommandIntentParser` + `TTSEngine`
  - **GUI**: `shadowtrace_suite.gui.launch_gui()`
  - **CLI**: `python3 -m shadowtrace_suite.cli`
- Check `logs/shadowtrace.log` after any test session to verify rotating file logs record technical details cleanly without leaking secrets.
