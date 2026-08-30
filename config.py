"""
Configuration management for Secure File Transfer Monitoring System.
Loads settings from environment variables and .env file.
"""

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional, List

from dotenv import load_dotenv


@dataclass
class DatabaseConfig:
    db_type: str = "sqlite"  # "sqlite" or "postgres"
    path: str = "./data/monitor.db"  # for sqlite
    host: str = "localhost"
    port: int = 5432
    name: str = "sftm_db"
    user: str = "postgres"
    password: str = ""
    url: Optional[str] = None
    sslmode: str = "prefer"
    pool_size: int = 10


@dataclass
class LogConfig:
    level: str = "INFO"
    path: str = "./logs"
    format: str = "json"
    max_size_mb: int = 10
    backup_count: int = 5


@dataclass
class SFTPConfig:
    host: str = "localhost"
    port: int = 22
    username: str = "monitor"
    key_path: Optional[str] = None
    timeout: int = 30
    enabled: bool = True


@dataclass
class FTPConfig:
    host: str = "localhost"
    port: int = 21
    passive: bool = True
    timeout: int = 30
    enabled: bool = True


@dataclass
class HTTPSConfig:
    enabled: bool = True
    ports: List[int] = field(default_factory=lambda: [443, 8443])
    timeout: int = 30


@dataclass
class AlertConfig:
    email: Optional[str] = None
    webhook_url: Optional[str] = None
    threshold: str = "medium"  # low, medium, high, critical


@dataclass
class DashboardConfig:
    refresh_rate: int = 2
    color: bool = True


@dataclass
class FSMonitorConfig:
    enabled: bool = True
    watch_path: str = "."
    recursive: bool = True
    ignore_dirs: List[str] = field(default_factory=lambda: ["__pycache__", ".git", "logs", "data"])
    restricted_paths: List[str] = field(default_factory=lambda: ["/etc/passwd", "/etc/shadow", "C:\\Windows\\System32\\config", ".env"])


@dataclass
class Config:
    """Main configuration container."""
    database: DatabaseConfig = field(default_factory=DatabaseConfig)
    log: LogConfig = field(default_factory=LogConfig)
    sftp: SFTPConfig = field(default_factory=SFTPConfig)
    ftp: FTPConfig = field(default_factory=FTPConfig)
    https: HTTPSConfig = field(default_factory=HTTPSConfig)
    alert: AlertConfig = field(default_factory=AlertConfig)
    dashboard: DashboardConfig = field(default_factory=DashboardConfig)
    fs_monitor: FSMonitorConfig = field(default_factory=FSMonitorConfig)
    base_dir: Path = field(default_factory=Path.cwd)

    @classmethod
    def load(cls, env_path: Optional[str] = None) -> "Config":
        """Load configuration from environment variables."""
        if env_path is None:
            env_path = Path.cwd() / ".env"

        load_dotenv(dotenv_path=env_path)

        config = cls()

        # Database
        config.database.db_type = os.getenv("DATABASE_TYPE", os.getenv("DB_TYPE", config.database.db_type)).lower()
        config.database.path = os.getenv("DATABASE_PATH", os.getenv("DB_PATH", config.database.path))
        config.database.url = os.getenv("DATABASE_URL", os.getenv("POSTGRES_URL", config.database.url))
        config.database.host = os.getenv("POSTGRES_HOST", os.getenv("DB_HOST", config.database.host))
        if os.getenv("POSTGRES_PORT") or os.getenv("DB_PORT"):
            config.database.port = int(os.getenv("POSTGRES_PORT") or os.getenv("DB_PORT", "5432"))
        config.database.name = os.getenv("POSTGRES_DB", os.getenv("DB_NAME", config.database.name))
        config.database.user = os.getenv("POSTGRES_USER", os.getenv("DB_USER", config.database.user))
        config.database.password = os.getenv("POSTGRES_PASSWORD", os.getenv("DB_PASSWORD", config.database.password))
        config.database.sslmode = os.getenv("POSTGRES_SSLMODE", os.getenv("DB_SSLMODE", config.database.sslmode))
        if os.getenv("DATABASE_POOL_SIZE"):
            config.database.pool_size = int(os.getenv("DATABASE_POOL_SIZE", "10"))

        # Logging
        config.log.level = os.getenv("LOG_LEVEL", config.log.level)
        config.log.path = os.getenv("LOG_PATH", config.log.path)
        config.log.format = os.getenv("LOG_FORMAT", config.log.format)

        # SFTP
        config.sftp.host = os.getenv("SFTP_HOST", config.sftp.host)
        if os.getenv("SFTP_PORT"):
            config.sftp.port = int(os.getenv("SFTP_PORT", "22"))
        config.sftp.username = os.getenv("SFTP_USERNAME", config.sftp.username)
        config.sftp.key_path = os.getenv("SFTP_KEY_PATH", config.sftp.key_path)

        # FTP
        config.ftp.host = os.getenv("FTP_HOST", config.ftp.host)
        if os.getenv("FTP_PORT"):
            config.ftp.port = int(os.getenv("FTP_PORT", "21"))
        if os.getenv("FTP_PASSIVE") is not None:
            config.ftp.passive = os.getenv("FTP_PASSIVE") == "true"

        # HTTPS
        config.https.enabled = os.getenv("HTTPS_MONITOR_ENABLED", "true").lower() == "true"
        ports_env = os.getenv("HTTPS_PORTS")
        if ports_env:
            config.https.ports = [int(p.strip()) for p in ports_env.split(",")]

        # Alerts
        config.alert.email = os.getenv("ALERT_EMAIL", config.alert.email)
        config.alert.webhook_url = os.getenv("ALERT_WEBHOOK_URL", config.alert.webhook_url)
        config.alert.threshold = os.getenv("ALERT_THRESHOLD", config.alert.threshold)

        # Dashboard
        if os.getenv("DASHBOARD_REFRESH_RATE"):
            config.dashboard.refresh_rate = int(os.getenv("DASHBOARD_REFRESH_RATE", "2"))
        if os.getenv("DASHBOARD_COLOR") is not None:
            config.dashboard.color = os.getenv("DASHBOARD_COLOR", "true").lower() == "true"

        # FS Monitor
        config.fs_monitor.enabled = os.getenv("FS_MONITOR_ENABLED", "true").lower() == "true"
        config.fs_monitor.watch_path = os.getenv("FS_WATCH_PATH", config.fs_monitor.watch_path)
        if os.getenv("FS_RESTRICTED_PATHS"):
            config.fs_monitor.restricted_paths = [p.strip() for p in os.getenv("FS_RESTRICTED_PATHS").split(",")]

        return config

    def ensure_dirs(self) -> None:
        """Create necessary directories for database and logs."""
        Path(self.database.path).parent.mkdir(parents=True, exist_ok=True)
        Path(self.log.path).mkdir(parents=True, exist_ok=True)

    def validate(self) -> List[str]:
        """Validate startup configuration parameters. Returns list of error messages."""
        errors: List[str] = []
        if self.database.db_type not in ["sqlite", "postgres"]:
            errors.append(f"Invalid database type '{self.database.db_type}', must be 'sqlite' or 'postgres'")
        if self.log.level not in ["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"]:
            errors.append(f"Invalid log level '{self.log.level}'")
        if self.sftp.enabled and not (1 <= self.sftp.port <= 65535):
            errors.append(f"Invalid SFTP port '{self.sftp.port}'")
        if self.ftp.enabled and not (1 <= self.ftp.port <= 65535):
            errors.append(f"Invalid FTP port '{self.ftp.port}'")
        return errors

    from_env = load
