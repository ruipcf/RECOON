"""
Configuration settings for RECOON Backend
Uses pydantic-settings for environment variable management
"""

from pydantic_settings import BaseSettings
from functools import lru_cache


class Settings(BaseSettings):
    """Application settings loaded from environment variables"""

    # App settings
    app_name: str = "RECOON API"
    app_version: str = "1.0.0"
    debug: bool = False

    # Server settings
    host: str = "0.0.0.0"  # nosec B104 — intentional: container binds all interfaces
    port: int = 8000

    # CORS settings
    cors_origins: list[str] = ["http://localhost:3000", "http://frontend:3000"]

    # Database settings
    database_url: str = "postgresql+asyncpg://recoon:recoon_secret@postgres:5432/recoon"

    # Auth settings
    jwt_secret_key: str = "recoon-jwt-secret-change-in-production"
    jwt_algorithm: str = "HS256"
    jwt_expiration_minutes: int = 1440  # 24 hours

    # Kali / NyxStrike settings
    kali_host: str = "kali"
    nyxstrike_server_url: str = "http://kali:8888"

    # Background tasks
    max_background_workers: int = 4

    class Config:
        env_file = ".env"
        env_file_encoding = "utf-8"
        case_sensitive = False


@lru_cache()
def get_settings() -> Settings:
    """Get cached settings instance"""
    return Settings()
