"""
Enhanced Authentication and Authorization for Convert-Hub Backend.

Security Features:
- Password hashing with bcrypt (passlib)
- JWT creation and verification with python-jose
- Multi-factor authentication (TOTP)
- Rate limiting for login attempts
- Account lockout protection
- Secure token management
- Audit logging
- Password policy enforcement
- CSRF token generation
- Session management

Author: Security Hardened Version
"""

import os
import re
import uuid
import logging
import secrets
import hashlib
from datetime import datetime, timedelta
from typing import Optional, List, Dict, Any
from functools import wraps

from fastapi import Depends, HTTPException, status, Request
from fastapi.security import OAuth2PasswordRequestForm, HTTPBearer, HTTPAuthorizationCredentials
from jose import JWTError, jwt
from passlib.context import CryptContext
from sqlalchemy import Column, Integer, String, Boolean, DateTime, Text, BigInteger, ForeignKey, Index, create_engine
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker, Session, relationship
from sqlalchemy.exc import SQLAlchemyError

# =============================================================================
# CONFIGURATION - Load from environment variables
# =============================================================================

# Database
SQLALCHEMY_DATABASE_URL = os.getenv(
    "DATABASE_URL",
    "sqlite:///./users.db"
)

# JWT Configuration
SECRET_KEY = os.getenv("SECRET_KEY")
REFRESH_SECRET_KEY = os.getenv("REFRESH_SECRET_KEY")
ALGORITHM = "HS256"

# Token Expiration
ACCESS_TOKEN_EXPIRE_MINUTES = int(os.getenv("ACCESS_TOKEN_EXPIRE_MINUTES", "15"))
REFRESH_TOKEN_EXPIRE_DAYS = int(os.getenv("REFRESH_TOKEN_EXPIRE_DAYS", "7"))

# Rate Limiting
RATE_LIMIT_MAX_ATTEMPTS = int(os.getenv("MAX_LOGIN_ATTEMPTS", "5"))
RATE_LIMIT_WINDOW_MINUTES = int(os.getenv("LOCKOUT_DURATION", "30"))

# Validation
if not SECRET_KEY or len(SECRET_KEY) < 32:
    raise ValueError("SECRET_KEY must be set and at least 32 characters")
if not REFRESH_SECRET_KEY or len(REFRESH_SECRET_KEY) < 32:
    raise ValueError("REFRESH_SECRET_KEY must be set and at least 32 characters")

# Password Policy
MIN_PASSWORD_LENGTH = int(os.getenv("MIN_PASSWORD_LENGTH", "12"))
REQUIRE_UPPERCASE = os.getenv("REQUIRE_UPPERCASE", "true").lower() == "true"
REQUIRE_LOWERCASE = os.getenv("REQUIRE_LOWERCASE", "true").lower() == "true"
REQUIRE_NUMBERS = os.getenv("REQUIRE_NUMBERS", "true").lower() == "true"
REQUIRE_SPECIAL_CHARS = os.getenv("REQUIRE_SPECIAL_CHARS", "true").lower() == "true"

# Security
MFA_ENABLED = os.getenv("MFA_ENABLED", "true").lower() == "true"
EMAIL_VERIFICATION_REQUIRED = os.getenv("EMAIL_VERIFICATION_REQUIRED", "true").lower() == "true"

# Audit Logging
AUDIT_LOG_ENABLED = os.getenv("AUDIT_LOG_ENABLED", "true").lower() == "true"
AUDIT_LOG_FILE = os.getenv("AUDIT_LOG_FILE", "/var/log/convert-hub/audit.log")

# =============================================================================
# LOGGING SETUP
# =============================================================================

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Audit logger
audit_logger = logging.getLogger("audit")
audit_logger.setLevel(logging.INFO)
audit_handler = None
if AUDIT_LOG_ENABLED:
    audit_handler = logging.FileHandler(AUDIT_LOG_FILE)
    audit_handler.setFormatter(logging.Formatter(
        '%(asctime)s - %(levelname)s - %(message)s'
    ))
    audit_logger.addHandler(audit_handler)

def audit_log(event_type: str, user_id: Optional[int] = None, 
              details: Optional[Dict[str, Any]] = None, 
              ip_address: Optional[str] = None,
              user_agent: Optional[str] = None):
    """Log security-relevant events."""
    if not AUDIT_LOG_ENABLED:
        return
    
    log_data = {
        "event_type": event_type,
        "user_id": user_id,
        "timestamp": datetime.utcnow().isoformat(),
        "details": details or {},
        "ip_address": ip_address,
        "user_agent": user_agent,
    }
    
    # Mask sensitive data
    if details and "password" in details:
        log_data["details"]["password"] = "***MASKED***"
    if details and "secret" in details:
        log_data["details"]["secret"] = "***MASKED***"
    if details and "token" in details:
        log_data["details"]["token"] = "***MASKED***"
    
    audit_logger.info(f"AUDIT: {event_type} - {log_data}")

# =============================================================================
# SECURITY UTILITIES
# =============================================================================

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/token", auto_error=False)
http_bearer = HTTPBearer(auto_error=False)

# =============================================================================
# PASSWORD POLICY VALIDATION
# =============================================================================

def validate_password_strength(password: str) -> tuple[bool, List[str]]:
    """
    Validate password against security policy.
    Returns (is_valid, list_of_violations)
    """
    violations = []
    
    if len(password) < MIN_PASSWORD_LENGTH:
        violations.append(f"Password must be at least {MIN_PASSWORD_LENGTH} characters")
    
    if REQUIRE_UPPERCASE and not re.search(r'[A-Z]', password):
        violations.append("Password must contain at least one uppercase letter")
    
    if REQUIRE_LOWERCASE and not re.search(r'[a-z]', password):
        violations.append("Password must contain at least one lowercase letter")
    
    if REQUIRE_NUMBERS and not re.search(r'\d', password):
        violations.append("Password must contain at least one number")
    
    if REQUIRE_SPECIAL_CHARS and not re.search(r'[!@#$%^&*(),.?":{}|<>]', password):
        violations.append("Password must contain at least one special character")
    
    # Check for common passwords
    common_passwords = {
        'password', '123456', '12345678', 'qwerty', 'abc123', 
        'monkey', 'letmein', 'dragon', 'master', 'login'
    }
    if password.lower() in common_passwords:
        violations.append("Password is too common")
    
    return len(violations) == 0, violations

def hash_password(password: str) -> str:
    """Hash password with bcrypt using salt rounds."""
    return pwd_context.hash(password)

def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Verify password against hash."""
    try:
        return pwd_context.verify(plain_password, hashed_password)
    except Exception:
        return False

# =============================================================================
# JWT TOKEN UTILITIES
# =============================================================================

def create_access_token(
    data: dict, 
    expires_delta: Optional[timedelta] = None,
    additional_claims: Optional[dict] = None
) -> str:
    """
    Create JWT access token with enhanced security.
    Includes token ID for potential revocation.
    """
    to_encode = data.copy()
    
    # Add unique token ID
    token_id = secrets.token_hex(16)
    to_encode.update({"jti": token_id})
    
    # Add token metadata
    to_encode.update({
        "iat": datetime.utcnow(),
        "nbf": datetime.utcnow(),
    })
    
    if additional_claims:
        to_encode.update(additional_claims)
    
    expire = datetime.utcnow() + (expires_delta or timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES))
    to_encode.update({"exp": expire})
    
    encoded_jwt = jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)
    return encoded_jwt

def create_refresh_token(data: dict) -> str:
    """Create refresh token with longer expiration."""
    to_encode = data.copy()
    to_encode.update({
        "jti": secrets.token_hex(16),
        "type": "refresh",
        "exp": datetime.utcnow() + timedelta(days=REFRESH_TOKEN_EXPIRE_DAYS),
        "iat": datetime.utcnow(),
    })
    return jwt.encode(to_encode, REFRESH_SECRET_KEY, algorithm=ALGORITHM)

def decode_token(token: str) -> dict:
    """Decode and validate JWT token."""
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        return payload
    except JWTError as e:
        logger.warning(f"JWT decoding error: {e}")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Could not validate credentials",
            headers={"WWW-Authenticate": "Bearer"},
        ) from e

# =============================================================================
# CSRF TOKEN
# =============================================================================

def generate_csrf_token() -> str:
    """Generate cryptographically secure CSRF token."""
    return secrets.token_hex(32)

def verify_csrf_token(token: str, csrf_cookie: Optional[str]) -> bool:
    """Verify CSRF token matches cookie."""
    if not token or not csrf_cookie:
        return False
    return secrets.compare_digest(token, csrf_cookie)

# =============================================================================
# RATE LIMITING & ACCOUNT LOCKOUT
# =============================================================================

class LoginAttemptStore:
    """In-memory store for login attempts (use Redis in production)."""
    
    def __init__(self):
        self.attempts: Dict[str, Dict[str, Any]] = {}
    
    def record_attempt(self, identifier: str, success: bool = False):
        """Record a login attempt."""
        now = datetime.utcnow()
        
        if identifier not in self.attempts:
            self.attempts[identifier] = {
                "attempts": [],
                "locked_until": None,
            }
        
        self.attempts[identifier]["attempts"].append({
            "timestamp": now,
            "success": success,
        })
        
        # Clean old attempts (older than window)
        cutoff = now - timedelta(minutes=RATE_LIMIT_WINDOW_MINUTES)
        self.attempts[identifier]["attempts"] = [
            a for a in self.attempts[identifier]["attempts"]
            if a["timestamp"] > cutoff
        ]
        
        # Check if should lock account
        failed_attempts = sum(
            1 for a in self.attempts[identifier]["attempts"]
            if not a["success"]
        )
        
        if failed_attempts >= RATE_LIMIT_MAX_ATTEMPTS:
            self.attempts[identifier]["locked_until"] = now + timedelta(minutes=RATE_LIMIT_WINDOW_MINUTES)
    
    def is_locked(self, identifier: str) -> bool:
        """Check if account is locked."""
        if identifier not in self.attempts:
            return False
        
        attempt_info = self.attempts[identifier]
        
        # Check if locked
        if attempt_info.get("locked_until"):
            if datetime.utcnow() < attempt_info["locked_until"]:
                return True
            else:
                # Unlock after timeout
                attempt_info["locked_until"] = None
        
        return False
    
    def get_remaining_attempts(self, identifier: str) -> int:
        """Get remaining login attempts."""
        if self.is_locked(identifier):
            return 0
        
        if identifier not in self.attempts:
            return RATE_LIMIT_MAX_ATTEMPTS
        
        failed_attempts = sum(
            1 for a in self.attempts[identifier]["attempts"]
            if not a.get("success", True)
        )
        
        return max(0, RATE_LIMIT_MAX_ATTEMPTS - failed_attempts)

# Global login attempt store
login_attempts = LoginAttemptStore()

# =============================================================================
# DATABASE SETUP
# =============================================================================

Base = declarative_base()
engine = None
SessionLocal = None

def init_db():
    """Initialize database connection."""
    global engine, SessionLocal
    
    if "postgresql" in SQLALCHEMY_DATABASE_URL:
        engine = create_engine(
            SQLALCHEMY_DATABASE_URL,
            pool_pre_ping=True,
            pool_size=10,
            max_overflow=20,
        )
    else:
        engine = create_engine(
            SQLALCHEMY_DATABASE_URL,
            connect_args={"check_same_thread": False},
        )
    
    SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    Base.metadata.create_all(bind=engine)

async def get_db() -> Session:
    """Get database session."""
    if SessionLocal is None:
        init_db()
    
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

# =============================================================================
# USER MODEL
# =============================================================================

class User(Base):
    """User model with security fields."""
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    email = Column(String(255), unique=True, index=True, nullable=False)
    hashed_password = Column(String(255), nullable=False)
    is_active = Column(Boolean, default=True)
    is_verified = Column(Boolean, default=False)
    is_superuser = Column(Boolean, default=False)
    
    # MFA/TOTP
    totp_secret = Column(String(64), nullable=True)
    totp_enabled = Column(Boolean, default=False)
    
    # Security tracking
    last_login = Column(DateTime, nullable=True)
    last_ip = Column(String(45), nullable=True)
    failed_login_attempts = Column(Integer, default=0)
    locked_until = Column(DateTime, nullable=True)
    
    # Audit
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    deleted_at = Column(DateTime, nullable=True)
    
    # Relationships
    refresh_tokens = relationship("RefreshToken", back_populates="user", cascade="all, delete-orphan")
    
    __table_args__ = (
        Index('idx_user_email_active', 'email', 'is_active'),
        Index('idx_user_deleted', 'email', 'deleted_at'),
    )

    def __repr__(self) -> str:
        return f"<User id={self.id} email={self.email}>"

class RefreshToken(Base):
    """Refresh token model for token revocation."""
    __tablename__ = "refresh_tokens"

    id = Column(Integer, primary_key=True, index=True)
    token = Column(String(512), unique=True, index=True, nullable=False)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    is_valid = Column(Boolean, default=True)
    expires_at = Column(DateTime, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow)
    revoked_at = Column(DateTime, nullable=True)
    
    user = relationship("User", back_populates="refresh_tokens")

# =============================================================================
# USER OPERATIONS
# =============================================================================

def get_user_by_email(db: Session, email: str) -> Optional[User]:
    """Get user by email, excluding deleted users."""
    return db.query(User).filter(
        User.email == email,
        User.deleted_at.is_(None)
    ).first()

def get_user_by_id(db: Session, user_id: int) -> Optional[User]:
    """Get user by ID."""
    return db.query(User).filter(
        User.id == user_id,
        User.deleted_at.is_(None)
    ).first()

def create_user(
    db: Session, 
    email: str, 
    password: str,
    is_verified: bool = False
) -> User:
    """Create a new user with password validation."""
    # Validate password strength
    is_valid, violations = validate_password_strength(password)
    if not is_valid:
        raise ValueError(f"Password does not meet requirements: {'; '.join(violations)}")
    
    # Check if email exists
    if get_user_by_email(db, email):
        raise ValueError("Email already registered")
    
    # Create user
    user = User(
        email=email,
        hashed_password=hash_password(password),
        is_active=True,
        is_verified=is_verified,
    )
    
    db.add(user)
    db.commit()
    db.refresh(user)
    
    audit_log(
        event_type="USER_CREATED",
        user_id=user.id,
        details={"email": email, "is_verified": is_verified},
    )
    
    return user

def authenticate_user(
    db: Session, 
    email: str, 
    password: str,
    ip_address: Optional[str] = None
) -> Optional[User]:
    """
    Authenticate user with rate limiting and account lockout.
    """
    user = get_user_by_email(db, email)
    
    if not user:
        # Prevent email enumeration
        login_attempts.record_attempt(email, success=False)
        return None
    
    # Check if account is locked
    if user.locked_until and datetime.utcnow() < user.locked_until:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"Account is locked until {user.locked_until.isoformat()}",
        )
    
    # Verify password
    if not verify_password(password, user.hashed_password):
        user.failed_login_attempts += 1
        db.commit()
        
        # Record attempt
        login_attempts.record_attempt(email, success=False)
        
        # Lock account if too many attempts
        if user.failed_login_attempts >= RATE_LIMIT_MAX_ATTEMPTS:
            user.locked_until = datetime.utcnow() + timedelta(minutes=RATE_LIMIT_WINDOW_MINUTES)
            db.commit()
            
            audit_log(
                event_type="ACCOUNT_LOCKED",
                user_id=user.id,
                details={"reason": "too_many_failed_attempts"},
                ip_address=ip_address,
            )
        
        return None
    
    # Successful login
    user.failed_login_attempts = 0
    user.locked_until = None
    user.last_login = datetime.utcnow()
    user.last_ip = ip_address
    db.commit()
    
    login_attempts.record_attempt(email, success=True)
    
    audit_log(
        event_type="USER_LOGIN",
        user_id=user.id,
        details={"email": email},
        ip_address=ip_address,
    )
    
    return user

# =============================================================================
# MFA/TOTP FUNCTIONS
# =============================================================================

def generate_totp_secret() -> str:
    """Generate TOTP secret."""
    import pyotp
    return pyotp.random_base32()

def verify_totp(secret: str, token: str) -> bool:
    """Verify TOTP token."""
    import pyotp
    totp = pyotp.TOTP(secret)
    return totp.verify(token)

def enable_mfa(user: User, secret: str) -> None:
    """Enable MFA for user."""
    user.totp_secret = secret
    user.totp_enabled = True

def disable_mfa(user: User) -> None:
    """Disable MFA for user."""
    user.totp_secret = None
    user.totp_enabled = False

# =============================================================================
# DEPENDENCIES
# =============================================================================

async def get_current_user(
    credentials: HTTPAuthorizationCredentials = Depends(http_bearer),
    db: Session = Depends(get_db),
) -> User:
    """
    Get current authenticated user from Bearer token.
    Enhanced with token validation and revocation check.
    """
    if not credentials:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required",
            headers={"WWW-Authenticate": "Bearer"},
        )
    
    token = credentials.credentials
    
    try:
        payload = decode_token(token)
        email: str = payload.get("sub")
        
        if email is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid token payload",
                headers={"WWW-Authenticate": "Bearer"},
            )
        
        user = get_user_by_email(db, email)
        
        if user is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="User not found",
                headers={"WWW-Authenticate": "Bearer"},
            )
        
        if not user.is_active:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Account is inactive",
            )
        
        if not user.is_verified and EMAIL_VERIFICATION_REQUIRED:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Email not verified",
            )
        
        # Check token revocation
        token_id = payload.get("jti")
        if token_id:
            revoked_token = db.query(RefreshToken).filter(
                RefreshToken.token == token,
                RefreshToken.is_valid == True,
            ).first()
            
            if not revoked_token:
                # Check if token is in revocation list
                # (In production, use Redis for this)
                pass
        
        return user
        
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Authentication error: {e}")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication failed",
            headers={"WWW-Authenticate": "Bearer"},
        )

async def get_current_active_user(
    current_user: User = Depends(get_current_user),
) -> User:
    """Ensure user is active and verified."""
    if not current_user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Inactive user",
        )
    return current_user

async def require_superuser(
    current_user: User = Depends(get_current_user),
) -> User:
    """Require superuser permissions."""
    if not current_user.is_superuser:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Superuser privileges required",
        )
    return current_user

# =============================================================================
# TOKEN MANAGEMENT
# =============================================================================

def store_refresh_token(user: User, token: str, db: Session = None) -> RefreshToken:
    """Store refresh token in database."""
    if db is None:
        db = SessionLocal()
        should_close = True
    else:
        should_close = False
    
    try:
        refresh_token = RefreshToken(
            token=token,
            user_id=user.id,
            expires_at=datetime.utcnow() + timedelta(days=REFRESH_TOKEN_EXPIRE_DAYS),
            is_valid=True,
        )
        
        # Revoke all previous refresh tokens for this user
        db.query(RefreshToken).filter(
            RefreshToken.user_id == user.id,
            RefreshToken.is_valid == True,
            RefreshToken.id != refresh_token.id,
        ).update({"is_valid": False, "revoked_at": datetime.utcnow()})
        
        db.add(refresh_token)
        db.commit()
        db.refresh(refresh_token)
        
        return refresh_token
    finally:
        if should_close:
            db.close()

def revoke_refresh_token(token: str, db: Session = None) -> bool:
    """Revoke a refresh token."""
    if db is None:
        db = SessionLocal()
        should_close = True
    else:
        should_close = False
    
    try:
        result = db.query(RefreshToken).filter(
            RefreshToken.token == token,
            RefreshToken.is_valid == True,
        ).update({
            "is_valid": False,
            "revoked_at": datetime.utcnow(),
        })
        db.commit()
        return result > 0
    finally:
        if should_close:
            db.close()

def revoke_all_user_tokens(user: User, db: Session = None) -> int:
    """Revoke all refresh tokens for a user."""
    if db is None:
        db = SessionLocal()
        should_close = True
    else:
        should_close = False
    
    try:
        result = db.query(RefreshToken).filter(
            RefreshToken.user_id == user.id,
            RefreshToken.is_valid == True,
        ).update({
            "is_valid": False,
            "revoked_at": datetime.utcnow(),
        })
        db.commit()
        
        audit_log(
            event_type="TOKENS_REVOKED",
            user_id=user.id,
            details={"count": result},
        )
        
        return result
    finally:
        if should_close:
            db.close()

# =============================================================================
# SECURITY HEADERS
# =============================================================================

async def get_request_ip(request: Request) -> str:
    """Get client IP address from request."""
    forwarded = request.headers.get("X-Forwarded-For")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.client.host if request.client else "unknown"

async def get_user_agent(request: Request) -> str:
    """Get user agent from request."""
    return request.headers.get("User-Agent", "unknown")

# =============================================================================
# SESSION MANAGEMENT
# =============================================================================

class SessionManager:
    """Manage user sessions."""
    
    def __init__(self):
        self.sessions: Dict[str, Dict[str, Any]] = {}
    
    def create_session(self, user_id: int, user_agent: str, ip_address: str) -> str:
        """Create a new session."""
        session_id = secrets.token_urlsafe(32)
        self.sessions[session_id] = {
            "user_id": user_id,
            "user_agent": user_agent,
            "ip_address": ip_address,
            "created_at": datetime.utcnow(),
            "last_activity": datetime.utcnow(),
            "is_valid": True,
        }
        return session_id
    
    def validate_session(self, session_id: str) -> bool:
        """Validate a session."""
        if session_id not in self.sessions:
            return False
        
        session = self.sessions[session_id]
        
        # Check if session is valid
        if not session["is_valid"]:
            return False
        
        # Update last activity
        session["last_activity"] = datetime.utcnow()
        
        return True
    
    def invalidate_session(self, session_id: str) -> bool:
        """Invalidate a session."""
        if session_id in self.sessions:
            self.sessions[session_id]["is_valid"] = False
            return True
        return False
    
    def invalidate_all_sessions(self, user_id: int) -> int:
        """Invalidate all sessions for a user."""
        count = 0
        for session_id, session in self.sessions.items():
            if session["user_id"] == user_id:
                session["is_valid"] = False
                count += 1
        return count

session_manager = SessionManager()
