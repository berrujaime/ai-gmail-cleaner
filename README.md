# AI Gmail Cleaner

AI Gmail Cleaner is a small, experimental tool that classifies and helps triage Gmail messages using a local small LLM (via Ollama). It fetches message metadata with the Gmail API, applies simple rules and guardrails, and can export results to CSV. This project was vibecoded to explore how small local models behave on a GPU with ~8GB VRAM in a real task. It is not a professional or production-ready project.

## What It Does
- Fetches Gmail message metadata using OAuth.
- Classifies messages with a local model (e.g., `mistral` via Ollama) and simple post-rules.
- Highlights potential risk cases with basic guardrails.
- Lets you export classifications to CSV for review.

## Requirements
- Python 3.10+
- Ollama installed and running locally
  - Example model: `mistral` (fits in ~8GB VRAM, mileage varies)
- A Google Cloud project with Gmail API enabled
- OAuth 2.0 Client credentials JSON (Desktop application)

## Quick Start
1. Create and activate a virtual environment:
   - `python -m venv venv`
   - Linux/macOS: `source venv/bin/activate`
   - Windows (PowerShell): `venv\\Scripts\\Activate.ps1`
2. Install dependencies: `pip install -r requirements.txt`
3. Prepare Google credentials:
   - Create `credentials/` and place your OAuth client file as `credentials/credentials.json`.
   - On first run, the app will open a browser to authorize and will create `credentials/token.json`.
4. Start Ollama and pull a model:
   - `ollama pull mistral`
   - Ensure the Ollama server is running (default: `http://localhost:11434`).
5. Configure the app:
   - Review `config.yaml` for Gmail paths, Ollama URLs/model, and rule settings.
6. Run the application: `python app.py`

## Configuration
`config.yaml` holds all runtime settings. It does not contain secrets; it points to files under `credentials/` (which are ignored by git).

### gmail
- `credentials_path`: Path to your OAuth client JSON (Desktop). Used only to obtain/refresh tokens.
- `token_path`: Path to the OAuth token file created after first auth. The app reads/writes this file.
- `scopes`: Gmail API scopes. Default includes read-only and modify. Reduce if you want stricter permissions.

### ollama
- `url_chat`: Ollama `/api/chat` endpoint for structured outputs (preferred path).
- `url_generate`: Ollama `/api/generate` endpoint used as a fallback JSON mode.
- `model`: Local model name to use, e.g., `mistral`. Adjust to any model installed in Ollama.

### rules
- `newsletter_days`: If a message is categorized as newsletter, older-than-N days may be auto-triaged as deletable.
- `risk_confidence_threshold`: Below this confidence, the app marks results as “risk” to draw attention.
- `enable_guardrails`: When true, applies keyword-based safeguards to avoid risky actions (e.g., OTP/finance/credentials).

### ui
- `debounce_ms`: UI input debounce to avoid re-filtering too often while typing.
- `risk_row_bg`: Hex color used to highlight rows considered risky.

### performance
- `batch_fetch_size`: Page size for Gmail list calls. Larger batches reduce API calls but increase memory usage.
- `max_parallel_fetchers`: Parallel fetchers for message details. Keep small to avoid rate limits.

### csv
- `default_filename`: Default CSV export filename.

### cache
- `file`: JSON cache for model classifications to avoid reprocessing the same messages.

By default, sensitive/runtime artifacts are ignored by `.gitignore`:
- `credentials/` (OAuth client JSON and token)
- CSV exports like `gmail_cleaner_export.csv`
- Cache files like `cache_classification.json`

## Use Carefully
- This tool uses AI models that may be unreliable, hallucinate, or misclassify. Review results before taking any irreversible action in your mailbox.
- You are solely responsible for how you use this project and for any outcomes. Double-check important decisions and do not rely on this for critical workflows.
- This is an experimental, non-professional project built to test local small models; expect rough edges.

## License
This project is released under the MIT License. See `LICENSE` for details.

## Attribution / Notes
- Built as a quick experiment (“vibecoded”) to test small local LLMs on a single GPU (~8GB VRAM). Not production ready.
