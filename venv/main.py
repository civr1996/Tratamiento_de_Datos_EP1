from fastapi import FastAPI, HTTPException, Header
from pydantic import BaseModel, EmailStr
import logging

app = FastAPI(title="PhishGuard API")

logging.basicConfig(level=logging.INFO)

class EmailAnalysis(BaseModel):
    sender: EmailStr
    subject: str
    contains_link: bool
    urgent_language: bool
    attachments: bool

@app.get("/")
def home():
    return {"message": "PhishGuard API activa 🛡️"}

@app.post("/analyze-email")
def analyze_email(email: EmailAnalysis):

    score = 0
    reasons = []

    domain = email.sender.split("@")[1]

    if domain.endswith(".ru") or domain.endswith(".xyz"):
        score += 30
        reasons.append("Dominio sospechoso")

    if email.urgent_language:
        score += 20
        reasons.append("Lenguaje urgente detectado")

    if email.contains_link:
        score += 15
        reasons.append("Contiene enlace externo")

    if email.attachments:
        score += 10
        reasons.append("Contiene archivos adjuntos")

    if score >= 60:
        risk = "Alto"
    elif score >= 30:
        risk = "Medio"
    else:
        risk = "Bajo"

    logging.info(f"Email analizado: {email.sender}")

    return {
        "phishing_score": score,
        "risk_level": risk,
        "reasons": reasons
    }


    from fastapi import Header

@app.get("/secure")
def secure(api_key: str = Header(None)):
    if api_key != "12345":
        raise HTTPException(status_code=401, detail="No autorizado")
    return {"message": "Acceso permitido"}