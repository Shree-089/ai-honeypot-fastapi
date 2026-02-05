from pydantic import BaseModel
from typing import List
from fastapi import FastAPI, Header, HTTPException
from fastapi.responses import JSONResponse
import re

app = FastAPI()
import os
API_KEY = os.getenv("API_KEY")


sessions = {}

SCAM_KEYWORDS = [
    "account blocked",
    "verify immediately",
    "urgent",
    "bank",
    "upi",
    "click"
]

# ------------------ MODELS ------------------

class ExtractedIntelligence(BaseModel):
    upiIds: List[str]
    bankAccounts: List[str]
    urls: List[str]


class HoneypotResponse(BaseModel):
    sessionId: str
    scamDetected: bool
    agentActivated: bool
    agentReply: str
    extractedIntelligence: ExtractedIntelligence


# ------------------ HELPERS ------------------

def empty_intel():
    return {
        "upiIds": [],
        "bankAccounts": [],
        "urls": []
    }


def extract_intelligence(text: str):
    return {
        "upiIds": re.findall(r"[a-zA-Z0-9.\-_]+@[a-zA-Z]+", text),
        "urls": re.findall(r"https?://\S+", text),
        "bankAccounts": re.findall(r"\b\d{9,18}\b", text)
    }


def generate_agent_reply(extracted):
    upis = extracted.get("upiIds", [])
    urls = extracted.get("urls", [])
    banks = extracted.get("bankAccounts", [])

    if not upis and not urls and not banks:
        return "I’m really scared… can you please guide me step by step? I don’t understand what to do."

    if upis and not banks:
        return f"Is this UPI ID correct? `{upis[-1]}` I don’t want to make a mistake."

    if urls and not upis:
        return "The link isn’t opening properly. Can you resend it or explain what I should do?"

    if banks:
        return "I’ve never transferred money like this before. Are you sure this account is correct?"

    return "I’m confused… can you please explain again?"


# ------------------ API ------------------

@app.post("/honeypot", response_model=HoneypotResponse)
def honeypot(payload: dict, x_api_key: str = Header(None)):

    # API KEY CHECK
    if x_api_key != API_KEY:
        raise HTTPException(status_code=401, detail="Invalid API Key")

    # ---------- BULLETPROOF INPUT PARSING ----------
    if not isinstance(payload, dict):
        raise HTTPException(status_code=400, detail="Invalid JSON body")

    session_id = payload.get("sessionId") or "unknown-session"

    message = payload.get("message") or {}
    if not isinstance(message, dict):
        message = {}

    text = message.get("text")
    if not isinstance(text, str):
        text = ""

    text_lower = text.lower()
    # ----------------------------------------------

    # SESSION INIT
    if session_id not in sessions:
        sessions[session_id] = {
            "messages": [],
            "extracted": empty_intel()
        }

    sessions[session_id]["messages"].append(text_lower)

    # EXTRACTION
    new_info = extract_intelligence(text_lower)

    for key in new_info:
        sessions[session_id]["extracted"][key] = list(
            set(sessions[session_id]["extracted"][key] + new_info[key])
        )

    # SCAM DETECTION
    scam_detected = any(word in text_lower for word in SCAM_KEYWORDS)

    # AGENT REPLY
    agent_reply = generate_agent_reply(sessions[session_id]["extracted"])

    # SAFE RESPONSE
    return JSONResponse(
        status_code=200,
        content={
            "sessionId": session_id,
            "scamDetected": scam_detected,
            "agentActivated": scam_detected,
            "agentReply": agent_reply,
            "extractedIntelligence": sessions[session_id]["extracted"]
        }
    )
