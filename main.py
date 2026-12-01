from fastapi import FastAPI, UploadFile, File, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pathlib import Path
import hashlib
import os
import tempfile
import json
from datetime import datetime, timezone

app = FastAPI(title="Copyright Detection Pro API", version="1.0.0")

# For production, restrict origins and add authentication, rate limits and malware scanning.
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["*"],
)

MAX_BYTES = 500 * 1024 * 1024  # 500 MB MVP limit
ALLOWED = {"video/mp4", "video/quicktime", "video/webm", "video/x-matroska"}

@app.get("/health")
def health():
    return {"status": "ok", "service": "Copyright Detection Pro API"}

@app.post("/scan")
async def scan(file: UploadFile = File(...)):
    content_type = (file.content_type or "").lower()
    if content_type not in ALLOWED and not content_type.startswith("video/"):
        raise HTTPException(status_code=415, detail="শুধু ভিডিও ফাইল গ্রহণ করা হয়।")

    digest = hashlib.sha256()
    total = 0
    first_bytes = b""
    try:
        while True:
            chunk = await file.read(1024 * 1024)
            if not chunk:
                break
            if not first_bytes:
                first_bytes = chunk[:32]
            total += len(chunk)
            if total > MAX_BYTES:
                raise HTTPException(status_code=413, detail="ভিডিও 500 MB সীমা অতিক্রম করেছে।")
            digest.update(chunk)
    finally:
        await file.close()

    if total == 0:
        raise HTTPException(status_code=400, detail="খালি ফাইল গ্রহণযোগ্য নয়।")

    # This MVP creates a cryptographic file fingerprint only.
    # It does NOT establish copyright ownership or match third-party catalogs.
    return {
        "app": "Copyright Detection Pro",
        "scan_id": digest.hexdigest()[:16],
        "file_name": file.filename,
        "size_bytes": total,
        "sha256": digest.hexdigest(),
        "scanned_at": datetime.now(timezone.utc).isoformat(),
        "status": "reference_database_not_connected",
        "risk_score": None,
        "message_bn": (
            "ভিডিও সার্ভারে পৌঁছেছে এবং ফাইল ফিঙ্গারপ্রিন্ট তৈরি হয়েছে। "
            "এখনো কোনো অনুমোদিত কপিরাইট রেফারেন্স ডেটাবেস যুক্ত হয়নি; "
            "তাই কপিরাইট মিল বা নিরাপদ হওয়ার সিদ্ধান্ত দেওয়া যাচ্ছে না।"
        ),
        "next_step": "Connect a licensed reference catalog or your own authorized reference library."
    }
