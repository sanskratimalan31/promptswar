VEIL FastAPI backend quickstart

1. Copy main.py, requirements.txt and .gitignore into your existing Backend folder.
2. Open a terminal in Backend.
3. Run:
   python -m venv .venv
   .venv\Scripts\Activate.ps1
   pip install -r requirements.txt
   uvicorn main:app --reload --port 8000
4. Visit http://localhost:8000/api/health
5. API docs: http://localhost:8000/docs

SQLite database veil.db is created automatically in the Backend folder.
This backend stores only rules, preferences and aggregate audit metadata. It does not accept document text.
Set VEIL_CORS_ORIGINS to comma-separated exact frontend origins before deployment.
