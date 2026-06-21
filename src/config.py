import os
from pydantic_settings import BaseSettings, SettingsConfigDict

class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=os.path.join(os.path.dirname(os.path.dirname(__file__)), ".env"),
        env_file_encoding="utf-8",
        extra="ignore"
    )
    
    APP_ENV: str = "development"
    LOG_LEVEL: str = "INFO"
    DATABASE_URL: str = "postgresql+asyncpg://postgres:postgres@localhost:5432/log_analyzer"
    
    # Security/Analysis Rules
    SUSPICIOUS_AUTH_FAIL_LIMIT: int = 5
    SUSPICIOUS_TRAFFIC_LIMIT: int = 100
    SUSPICIOUS_WINDOW_SECONDS: int = 60

settings = Settings()
