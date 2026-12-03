"""
Application State Management
Manages shared state across the application including:
- Background task executor
- Docker manager for training VMs
"""

from typing import Dict, Any, Optional
from loguru import logger

from app.config import get_settings
from app.services.background import BackgroundExecutor


settings = get_settings()


class AppState:
    """
    Singleton-like application state manager.
    Initialized once at startup and shared across all requests.
    """

    _instance: Optional["AppState"] = None

    def __new__(cls):
        if cls._instance is None:
            cls._instance = super().__new__(cls)
            cls._instance._init_state()
        return cls._instance

    def _init_state(self):
        self.background_executor: Optional[BackgroundExecutor] = None
        self.docker_manager = None
        self._initialized = False
        self.active_msf_sessions: dict = {}  # session_name -> metadata dict
        self.msf_module_cache: Dict[str, Optional[str]] = {}  # cve_id -> module path or None (no module found)
        self.msf_module_index: Optional[Dict[str, Optional[str]]] = None  # full CVE→module index (None = not built yet)
        self._msf_index_building: bool = False  # coarse guard against parallel builds

    def initialize(self) -> None:
        if self._initialized:
            logger.warning("AppState already initialized")
            return

        logger.info("Initializing application state...")

        try:
            logger.info("Starting background executor...")
            self.background_executor = BackgroundExecutor(
                max_workers=settings.max_background_workers
            )
            self.background_executor.start()

            logger.info("Initializing Docker manager...")
            try:
                from app.services.docker_manager import DockerManager
                self.docker_manager = DockerManager()
            except Exception as e:
                logger.warning(f"Docker manager not available: {e}")
                self.docker_manager = None

            self._initialized = True
            logger.info("Application state initialized successfully")

        except Exception as e:
            logger.error(f"Failed to initialize application state: {e}")
            raise

    def shutdown(self) -> None:
        logger.info("Cleaning up application state...")
        if self.background_executor:
            self.background_executor.shutdown()
        self._initialized = False
        logger.info("Application state cleaned up")

    def get_stats(self) -> Dict[str, Any]:
        return {
            "initialized": self._initialized,
            "background_tasks": {
                "running": len(self.background_executor.get_running_tasks()) if self.background_executor else 0,
                "pending": len(self.background_executor.get_pending_tasks()) if self.background_executor else 0,
            } if self.background_executor else None
        }

    @property
    def is_ready(self) -> bool:
        return self._initialized


# Global app state instance
app_state = AppState()


def get_app_state() -> AppState:
    """Dependency for FastAPI routes."""
    return app_state
