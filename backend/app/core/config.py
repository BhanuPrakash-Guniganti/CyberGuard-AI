from pydantic_settings import BaseSettings, SettingsConfigDict
from typing import List, Optional
import os

class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="allow")

    PROJECT_NAME: str = "CyberGuard AI"
    VERSION: str = "1.0.0"
    API_V1_STR: str = "/api"
    
    # Server
    HOST: str = "0.0.0.0"
    PORT: int = 8000
    CORS_ORIGINS: List[str] = [
        "http://localhost:5173",
        "http://localhost:3000",
        "http://127.0.0.1:5173",
        "http://127.0.0.1:3000"
    ]
    
    # Database
    MONGODB_URI: str = "mongodb://localhost:27017"
    DB_NAME: str = "cyberguard_ai"
    
    # Auth & Security
    SECRET_KEY: str = "cyberguard_super_secret_jwt_key_2026_demo_soc"
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 480
    
    # AI & LLM Integration
    LLM_PROVIDER: str = "gemini"
    LLM_API_KEY: Optional[str] = None
    LLM_MODEL: str = "gemini-1.5-flash"
    
    # Incident Correlation & Risk Settings
    CORRELATION_TIME_WINDOW_MINUTES: int = 60
    RISK_THRESHOLD_LOW: int = 30
    RISK_THRESHOLD_MEDIUM: int = 60
    RISK_THRESHOLD_HIGH: int = 80

    # ML Versioning & Controlled Shadow Integration (V1 remains default)
    ML_MODEL_VERSION: str = "v1"
    ML_SHADOW_MODE: bool = False
    ML_HISTORY_WINDOW_MINUTES: int = 15
    ML_HISTORY_MAX_EVENTS: int = 200
    ML_SHADOW_COLLECTION: str = "ml_shadow_comparisons"

settings = Settings()
