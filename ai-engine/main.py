
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field
from typing import Literal
from dotenv import load_dotenv

# Load local environment configuration
load_dotenv()

# Initialize secrets before database imports
from secrets_loader import initialize_secrets

initialize_secrets()

# Import application modules after secret initialization
from database import check_connection, get_event_count
from predictor import predict_risk


app = FastAPI(
    title="AuthShield AI Risk Engine",
    version="1.1.0",
    description="AI-powered authentication security"
)


class LoginFeatures(BaseModel):

    failedAttempts: int = Field(ge=0)

    loginHour: int = Field(ge=0, le=23)

    isNewDevice: Literal[0, 1]

    isNewIP: Literal[0, 1]

    requestsPerMinute: int = Field(ge=0)

    isUnusualLocation: Literal[0, 1]


@app.get("/")
def home():

    return {
        "project": "AuthShield AI",
        "service": "AI Risk Engine",
        "status": "Running",
        "algorithm": "Isolation Forest",
        "modelTrained": True
    }


@app.get("/health")
def health():

    if not check_connection():

        raise HTTPException(
            status_code=503,
            detail="MongoDB unavailable"
        )

    return {
        "status": "Healthy",
        "service": "AI Engine",
        "mongodb": "Connected",
        "modelLoaded": True
    }


@app.get("/dataset/status")
def dataset_status():

    if not check_connection():

        raise HTTPException(
            status_code=503,
            detail="MongoDB unavailable"
        )

    return {
        "database": "authshield",
        "collection": "loginevents",
        "totalRecords": get_event_count(),
        "modelTrained": True
    }


@app.post("/predict")
def predict(data: LoginFeatures):

    return predict_risk(data.model_dump())
