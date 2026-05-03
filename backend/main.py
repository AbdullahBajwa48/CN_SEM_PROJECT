"""
NetSight — FastAPI Backend Entry Point
Run with: uvicorn main:app --reload --host 0.0.0.0 --port 8000
"""

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from routes.capture import router as capture_router

app = FastAPI(
    title="NetSight API",
    description="Network Traffic Monitoring and Analysis Platform",
    version="1.0.0"
)

# Allow frontend (served on any origin during development) to call this API
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(capture_router)


@app.get("/")
def root():
    return {"message": "NetSight API is running", "version": "1.0.0"}