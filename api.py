"""api.py
Experimental FastAPI REST service for the Multimodal Scam Detection System.
Implements the canonical integration contract specified in docs/API_CONTRACT.md.

Allows any web frontend (React, Next.js, Vue, mobile apps, curl) to run
multimodal threat analyses over Audio, URLs, SMS/Text, and Screenshots.
"""

from __future__ import annotations

import logging
import os
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import FastAPI, File, Form, HTTPException, UploadFile, status
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

# Ensure root repository directory is on sys.path
ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from fusion import analyze_multimodal

try:
    from dotenv import load_dotenv
    load_dotenv()
except Exception:
    pass

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s")
logger = logging.getLogger("scam_detection_api")

# Bound temporary disk usage for each modality (the HTTP server / proxy must
# separately enforce an overall request-body limit before multipart parsing).
MAX_AUDIO_BYTES = 20 * 1024 * 1024
MAX_SCREENSHOT_BYTES = 10 * 1024 * 1024
UPLOAD_CHUNK_BYTES = 64 * 1024


def _save_upload(upload: UploadFile, directory: Path, name: str, limit: int) -> str:
    """Copy a non-empty upload with a byte limit, using a server-generated name."""
    suffix = Path(upload.filename or "").suffix.lower()
    # Keep only short alphanumeric extensions; never use the supplied filename as a path.
    if len(suffix) > 10 or not suffix[1:].isalnum():
        suffix = ".wav" if name == "audio" else ".png"
    path = directory / (name + suffix)
    size = 0
    with path.open("wb") as output:
        while chunk := upload.file.read(UPLOAD_CHUNK_BYTES):
            size += len(chunk)
            if size > limit:
                raise HTTPException(status_code=413, detail=f"{name} exceeds the {limit // (1024 * 1024)} MiB limit.")
            output.write(chunk)
    if size == 0:
        raise HTTPException(status_code=400, detail=f"{name} upload is empty.")
    return str(path)


def _run_analysis(**kwargs: Any) -> Dict[str, Any]:
    """Keep unexpected implementation details out of the HTTP response."""
    try:
        return analyze_multimodal(**kwargs).to_dict()
    except Exception:
        logger.exception("Unexpected analysis failure")
        raise HTTPException(status_code=500, detail="Analysis failed. Please try again.") from None

app = FastAPI(
    title="Multimodal Scam & Deepfake Detection API",
    version="1.0.0",
    description="Unified API combining Audio Deepfake & Scam detection, 26-feature XGBoost URL phishing detection, NLP text analysis, and screenshot OCR forensic analysis.",
)

# Enable CORS for web and mobile frontends
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


class TextURLRequest(BaseModel):
    """Payload for text and URL only analysis via JSON."""

    url: Optional[str] = Field(default=None, description="Target URL or domain to evaluate")
    text: Optional[str] = Field(default=None, description="SMS, email, or chat transcript text")
    include_domain_intelligence: bool = Field(
        default=False,
        description="Whether to perform live DNS/WHOIS/TLS OSINT lookups (True is slower)",
    )
    explainer_provider: str = Field(
        default="auto",
        description="Explanation provider: 'auto', 'gemini', 'openai', or 'deterministic'",
    )


@app.get("/api/health")
def health_check() -> Dict[str, Any]:
    """Returns server status and available models."""
    return {
        "status": "healthy",
        "service": "Multimodal Scam & Deepfake Detection API",
        "version": "1.0.0",
        "available_modalities": ["audio_scam", "audio_spoof", "url", "text", "screenshot"],
        "docs_url": "/docs",
    }


@app.get("/api/scenarios")
def list_scenarios() -> List[Dict[str, Any]]:
    """Returns preset test scenarios for easy frontend demo integration."""
    return [
        {
            "id": "threat_convergence",
            "name": "Threat Convergence (Audio + URL Phishing)",
            "description": "Simultaneous fraudulent phone call and malicious PayPal credential harvest URL.",
            "url": "http://paypal.com-account-verify.online/login",
            "text": "URGENT: Your Chase bank account is suspended. Verify credentials immediately at http://paypal.com-account-verify.online/login",
            "sample_audio": "audio_model/dataset/SCAM_CALLS/scam_22.wav",
        },
        {
            "id": "benign_safe",
            "name": "Legitimate Communication",
            "description": "Normal conversation and verified secure website.",
            "url": "https://www.google.com",
            "text": "Hi Mom, I will be home by 6 PM for dinner. Let me know if you need any groceries on my way back.",
            "sample_audio": "audio_model/dataset/NORMAL_CALLS/normal_17.wav",
        },
        {
            "id": "delivery_scam",
            "name": "Package Delivery Smishing",
            "description": "Postal failure text asking for fake redelivery fee.",
            "url": "http://usps-update-parcel.com/track",
            "text": "USPS Alert: Your package delivery has failed due to an incomplete address. Pay the 1.99 redelivery fee to reschedule.",
            "sample_audio": None,
        },
    ]


@app.post("/api/analyze")
def analyze(
    url: Optional[str] = Form(default=None),
    text: Optional[str] = Form(default=None),
    include_domain_intelligence: bool = Form(default=False),
    explainer_provider: str = Form(default="auto"),
    audio: Optional[UploadFile] = File(default=None),
    screenshot: Optional[UploadFile] = File(default=None),
) -> Dict[str, Any]:
    """Multipart endpoint to analyze any combination of Audio, URL, Text, and Screenshot.

    Files are streamed to temporary storage, evaluated through the multimodal pipeline,
    and automatically cleaned up.
    """
    clean_url = url.strip() if url and url.strip() else None
    clean_text = text.strip() if text and text.strip() else None

    # A private directory is removed on success, validation failure or inference failure.
    # A synchronous endpoint keeps blocking file I/O and model inference off the event loop.
    try:
        with tempfile.TemporaryDirectory(prefix="scam-analysis-") as temporary:
            directory = Path(temporary)
            temp_audio_path = (
                _save_upload(audio, directory, "audio", MAX_AUDIO_BYTES)
                if audio is not None and audio.filename else None
            )
            temp_screenshot_path = (
                _save_upload(screenshot, directory, "screenshot", MAX_SCREENSHOT_BYTES)
                if screenshot is not None and screenshot.filename else None
            )
            if not any([temp_audio_path, temp_screenshot_path, clean_url, clean_text]):
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="At least one modality (audio, url, text, screenshot) must be supplied.",
                )

            logger.info(
                "Analyzing multimodal request (audio=%s, url=%s, text=%s, screenshot=%s, osint=%s)",
                bool(temp_audio_path), bool(clean_url), bool(clean_text),
                bool(temp_screenshot_path), include_domain_intelligence,
            )
            return _run_analysis(
                audio_path=temp_audio_path,
                url=clean_url,
                text=clean_text,
                screenshot_path=temp_screenshot_path,
                include_domain_intelligence=include_domain_intelligence,
                explainer_provider=explainer_provider,
            )
    except HTTPException:
        raise
    except OSError:
        logger.exception("Temporary upload processing failed")
        raise HTTPException(status_code=500, detail="Upload processing failed. Please try again.") from None


@app.post("/api/analyze/json")
def analyze_json(payload: TextURLRequest) -> Dict[str, Any]:
    """JSON-only endpoint for lightweight clients analyzing URLs and text without file uploads."""
    clean_url = payload.url.strip() if payload.url and payload.url.strip() else None
    clean_text = payload.text.strip() if payload.text and payload.text.strip() else None

    if not clean_url and not clean_text:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Either 'url' or 'text' must be provided.",
        )

    return _run_analysis(
        url=clean_url,
        text=clean_text,
        include_domain_intelligence=payload.include_domain_intelligence,
        explainer_provider=payload.explainer_provider,
    )


if __name__ == "__main__":
    import uvicorn

    uvicorn.run("api:app", host="0.0.0.0", port=8000, reload=True)

