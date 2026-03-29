"""
Security Configuration for Convert-Hub
Centralized security settings and policies
"""

import os
from typing import List, Dict, Any, Optional
from dataclasses import dataclass, field

# =============================================================================
# SECURITY POLICIES
# =============================================================================

@dataclass
class SecurityConfig:
    """Centralized security configuration."""
    
    # JWT Settings
    JWT_SECRET_KEY: str = field(default_factory=lambda: os.getenv("SECRET_KEY", ""))
    JWT_REFRESH_SECRET_KEY: str = field(default_factory=lambda: os.getenv("REFRESH_SECRET_KEY", ""))
    JWT_ALGORITHM: str = "HS256"
    JWT_ACCESS_TOKEN_EXPIRE_MINUTES: int = int(os.getenv("ACCESS_TOKEN_EXPIRE_MINUTES", "15"))
    JWT_REFRESH_TOKEN_EXPIRE_DAYS: int = int(os.getenv("REFRESH_TOKEN_EXPIRE_DAYS", "7"))
    
    # Rate Limiting
    RATE_LIMIT_REQUESTS_PER_MINUTE: int = int(os.getenv("RATE_LIMIT_REQUESTS", "60"))
    RATE_LIMIT_CONVERSIONS_PER_MINUTE: int = int(os.getenv("RATE_LIMIT_CONVERSIONS", "10"))
    RATE_LIMIT_MAX_LOGIN_ATTEMPTS: int = int(os.getenv("MAX_LOGIN_ATTEMPTS", "5"))
    RATE_LIMIT_LOCKOUT_DURATION_MINUTES: int = int(os.getenv("LOCKOUT_DURATION", "30"))
    
    # File Upload Settings
    MAX_FILE_SIZE: int = int(os.getenv("MAX_FILE_SIZE", "104857600"))  # 100MB
    MAX_TOTAL_SIZE: int = int(os.getenv("MAX_TOTAL_SIZE", "524288000"))  # 500MB
    MAX_FILES_PER_UPLOAD: int = int(os.getenv("MAX_FILES_PER_UPLOAD", "10"))
    MAX_CONCURRENT_UPLOADS: int = int(os.getenv("MAX_CONCURRENT_UPLOADS", "5"))
    
    # Allowed File Extensions
    ALLOWED_EXTENSIONS: set = field(default_factory=lambda: set(
        os.getenv("ALLOWED_EXTENSIONS", 
            "pdf;docx;doc;txt;csv;xlsx;pptx;ppt;jpg;jpeg;png;gif;webp;mp4;mov;avi;mkv;zip;tar;gz").split(";")
    ))
    
    # Blocked File Extensions
    BLOCKED_EXTENSIONS: set = field(default_factory=lambda: set(
        os.getenv("BLOCKED_EXTENSIONS",
            "exe;bat;cmd;ps1;sh;js;php;asp;aspx;jsp;cgi;pl;py;rb;vbs;dll;so;bin").split(";")
    ))
    
    # File Storage Paths
    TMP_ROOT: str = os.getenv("TMP_ROOT", "/var/tmp/convert-hub")
    OUTPUT_ROOT: str = os.getenv("OUTPUT_ROOT", "/var/output/convert-hub")
    
    # CORS Settings
    CORS_ORIGINS: List[str] = field(default_factory=lambda: [
        origin.strip() for origin in os.getenv("CORS_ORIGINS", "*").split(";")
    ])
    
    # Password Policy
    MIN_PASSWORD_LENGTH: int = int(os.getenv("MIN_PASSWORD_LENGTH", "12"))
    REQUIRE_UPPERCASE: bool = os.getenv("REQUIRE_UPPERCASE", "true").lower() == "true"
    REQUIRE_LOWERCASE: bool = os.getenv("REQUIRE_LOWERCASE", "true").lower() == "true"
    REQUIRE_NUMBERS: bool = os.getenv("REQUIRE_NUMBERS", "true").lower() == "true"
    REQUIRE_SPECIAL_CHARS: bool = os.getenv("REQUIRE_SPECIAL_CHARS", "true").lower() == "true"
    
    # MFA Settings
    MFA_ENABLED: bool = os.getenv("MFA_ENABLED", "true").lower() == "true"
    EMAIL_VERIFICATION_REQUIRED: bool = os.getenv("EMAIL_VERIFICATION_REQUIRED", "true").lower() == "true"
    
    # Malware Scanning
    ENABLE_CLAMAV: bool = os.getenv("ENABLE_CLAMAV", "false").lower() == "true"
    CLAMAV_SERVER: str = os.getenv("CLAMAV_SERVER", "clamav:3310")
    CLAMAV_SCAN_DEPTH: int = int(os.getenv("CLAMAV_SCAN_DEPTH", "10"))
    
    # Audit Logging
    AUDIT_LOG_ENABLED: bool = os.getenv("AUDIT_LOG_ENABLED", "true").lower() == "true"
    AUDIT_LOG_FILE: str = os.getenv("AUDIT_LOG_FILE", "/var/log/convert-hub/audit.log")
    LOG_SENSITIVE_OPERATIONS: bool = os.getenv("LOG_SENSITIVE_OPERATIONS", "true").lower() == "true"
    
    # Database
    DATABASE_URL: str = os.getenv("DATABASE_URL", "sqlite:///./users.db")
    DATABASE_POOL_SIZE: int = 10
    DATABASE_MAX_OVERFLOW: int = 20
    
    # Environment
    ENVIRONMENT: str = os.getenv("ENVIRONMENT", "development")
    DEBUG: bool = os.getenv("DEBUG", "false").lower() == "true"
    
    # Security Headers
    ENABLE_SECURITY_HEADERS: bool = os.getenv("ENABLE_SECURITY_HEADERS", "true").lower() == "true"
    HSTS_MAX_AGE: int = int(os.getenv("HSTS_MAX_AGE", "31536000"))
    
    # Application Limits
    API_RATE_LIMIT: int = int(os.getenv("API_RATE_LIMIT", "100"))
    
    # Monitoring
    MONITORING_ENABLED: bool = os.getenv("MONITORING_ENABLED", "true").lower() == "true"
    SENTRY_DSN: str = os.getenv("SENTRY_DSN", "")
    PROMETHEUS_ENABLED: bool = os.getenv("PROMETHEUS_ENABLED", "true").lower() == "true"
    PROMETHEUS_PORT: int = int(os.getenv("PROMETHEUS_PORT", "9090"))
    
    # Allowed Hosts (production)
    ALLOWED_HOSTS: List[str] = field(default_factory=lambda: [
        host.strip() for host in os.getenv("ALLOWED_HOSTS", "").split(",") if host.strip()
    ])
    
    # CSRF Settings
    CSRF_COOKIE_SECURE: bool = True
    CSRF_COOKIE_HTTPONLY: bool = True
    CSRF_COOKIE_SAMESITE: str = "lax"
    CSRF_COOKIE_MAX_AGE: int = 86400  # 24 hours
    
    # Session Settings
    SESSION_COOKIE_SECURE: bool = True
    SESSION_COOKIE_HTTPONLY: bool = True
    SESSION_COOKIE_SAMESITE: str = "lax"
    SESSION_COOKIE_MAX_AGE: int = 3600  # 1 hour
    
    # SSL Settings
    ENABLE_HTTPS: bool = os.getenv("ENABLE_HTTPS", "false").lower() == "true"
    SSL_CERT_PATH: str = os.getenv("SSL_CERT_PATH", "/etc/ssl/certs/convert-hub.crt")
    SSL_KEY_PATH: str = os.getenv("SSL_KEY_PATH", "/etc/ssl/private/convert-hub.key")
    
    # Content Security Policy
    CSP_DEFAULT_SRC: str = "'self'"
    CSP_SCRIPT_SRC: str = "'self'"
    CSP_STYLE_SRC: str = "'self'"
    CSP_IMG_SRC: str = "'self' data:"
    CSP_CONNECT_SRC: str = "'self'"
    CSP_FONT_SRC: str = "'self'"
    CSP_OBJECT_SRC: str = "'none'"
    CSP_FRAME_ANCESTORS: str = "'none'"
    CSP_BASE_URI: str = "'self'"
    CSP_FORM_ACTION: str = "'self'"
    
    def validate(self) -> List[str]:
        """Validate configuration and return list of issues."""
        issues = []
        
        # Check JWT secret
        if not self.JWT_SECRET_KEY or len(self.JWT_SECRET_KEY) < 32:
            issues.append("JWT_SECRET_KEY must be at least 32 characters")
        
        # Check refresh secret
        if not self.JWT_REFRESH_SECRET_KEY or len(self.JWT_REFRESH_SECRET_KEY) < 32:
            issues.append("JWT_REFRESH_SECRET_KEY must be at least 32 characters")
        
        # Check environment
        if self.ENVIRONMENT == "production" and not self.JWT_SECRET_KEY:
            issues.append("Production environment requires JWT_SECRET_KEY to be set")
        
        # Check database
        if self.ENVIRONMENT == "production" and "sqlite" in self.DATABASE_URL:
            issues.append("SQLite is not recommended for production. Use PostgreSQL.")
        
        # Check allowed origins
        if "*" in self.CORS_ORIGINS and self.ENVIRONMENT == "production":
            issues.append("CORS_ORIGINS should not allow all origins in production")
        
        # Check file paths
        if not os.path.exists(self.TMP_ROOT):
            issues.append(f"TMP_ROOT directory does not exist: {self.TMP_ROOT}")
        
        if not os.path.exists(self.OUTPUT_ROOT):
            issues.append(f"OUTPUT_ROOT directory does not exist: {self.OUTPUT_ROOT}")
        
        return issues
    
    @property
    def is_production(self) -> bool:
        """Check if running in production."""
        return self.ENVIRONMENT == "production"
    
    @property
    def is_debug(self) -> bool:
        """Check if debug mode is enabled."""
        return self.DEBUG
    
    def get_csp_header(self) -> str:
        """Get Content-Security-Policy header value."""
        return "; ".join([
            f"default-src {self.CSP_DEFAULT_SRC}",
            f"script-src {self.CSP_SCRIPT_SRC}",
            f"style-src {self.CSP_STYLE_SRC}",
            f"img-src {self.CSP_IMG_SRC}",
            f"font-src {self.CSP_FONT_SRC}",
            f"object-src {self.CSP_OBJECT_SRC}",
            f"base-uri {self.CSP_BASE_URI}",
            f"form-action {self.CSP_FORM_ACTION}",
        ])
    
    def get_hsts_header(self) -> str:
        """Get Strict-Transport-Security header value."""
        return f"max-age={self.HSTS_MAX_AGE}; includeSubDomains; preload"

# =============================================================================
# SECURITY POLICY CONSTANTS
# =============================================================================

# Maximum request body size
MAX_REQUEST_SIZE = 100 * 1024 * 1024  # 100MB

# Maximum header size
MAX_HEADER_SIZE = 8 * 1024  # 8KB

# Maximum number of headers
MAX_HEADERS = 100

# Request timeout
REQUEST_TIMEOUT = 60  # seconds

# Connection timeout
CONNECTION_TIMEOUT = 30  # seconds

# Keep-alive timeout
KEEPALIVE_TIMEOUT = 65  # seconds

# =============================================================================
# SECURITY FUNCTIONS
# =============================================================================

def is_safe_path(path: str, base_path: str) -> bool:
    """
    Check if a path is safe (no path traversal).
    
    Args:
        path: The path to check
        base_path: The base directory path
    
    Returns:
        True if the path is safe, False otherwise
    """
    # Resolve both paths to absolute paths
    abs_path = os.path.abspath(path)
    abs_base = os.path.abspath(base_path)
    
    # Check if path is within base path
    return abs_path.startswith(abs_base + os.sep) or abs_path == abs_base

def sanitize_path(path: str) -> str:
    """
    Sanitize a path to prevent path traversal attacks.
    
    Args:
        path: The path to sanitize
    
    Returns:
        Sanitized path
    """
    # Remove any path components
    path = os.path.basename(path)
    
    # Remove null bytes
    path = path.replace('\x00', '')
    
    # Remove any backslashes (Windows-style)
    path = path.replace('\\', '/')
    
    # Limit length
    path = path[:255]
    
    return path

def hash_sensitive_data(data: str, salt: Optional[str] = None) -> str:
    """
    Hash sensitive data for comparison without storing plaintext.
    
    Args:
        data: The data to hash
        salt: Optional salt value
    
    Returns:
        Hashed data
    """
    if salt is None:
        salt = os.getenv("DATA_SALT", "default_salt_change_me")
    
    return hashlib.sha256((data + salt).encode()).hexdigest()

def constant_time_compare(a: str, b: str) -> bool:
    """
    Compare two strings in constant time to prevent timing attacks.
    
    Args:
        a: First string
        b: Second string
    
    Returns:
        True if strings are equal, False otherwise
    """
    import hmac
    return hmac.compare_digest(a.encode(), b.encode())

# =============================================================================
# INITIALIZATION
# =============================================================================

# Global config instance
config = SecurityConfig()

def get_security_config() -> SecurityConfig:
    """Get the global security configuration."""
    return config
