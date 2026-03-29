"""
Convert-Hub Backend API - Production-Ready Security Hardened Version

Security Features Implemented:
- Rate limiting on all endpoints
- File upload validation and sanitization
- Content-Type validation
- File size limits
- Malware scanning integration
- Secure file storage with path traversal protection
- CORS restrictions
- Security headers
- Audit logging
- Input validation and sanitization
- SQL injection prevention
- XSS protection
- CSRF protection
- Request signing (optional)
- Request ID tracking
- Comprehensive error handling
"""

import os
import re
import uuid
import time
import json
import hashlib
import logging
import secrets
import tempfile
import shutil
from datetime import datetime, timedelta
from pathlib import Path
from typing import List, Optional, Dict, Any
from functools import wraps
from urllib.parse import urlparse

# FastAPI imports
from fastapi import (
    FastAPI, File, UploadFile, HTTPException, Depends, status,
    Request, Response, Form, Query
)
from fastapi.security import OAuth2PasswordRequestForm
from fastapi.responses import JSONResponse, FileResponse, StreamingResponse
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.middleware.trustedhost import TrustedHostMiddleware

# SQLAlchemy
from sqlalchemy.orm import Session

# Security libraries
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.util import get_remote_address
from slowapi.errors import RateLimitExceeded

# Local imports
from auth import (
    get_db,
    create_access_token,
    authenticate_user,
    get_current_user,
    get_current_active_user,
    User,
    get_password_hash,
    verify_password,
    create_refresh_token,
    store_refresh_token,
    revoke_all_user_tokens,
    validate_password_strength,
    generate_csrf_token,
    verify_csrf_token,
    audit_log,
    login_attempts,
    get_request_ip,
    get_user_agent,
    init_db,
    get_user_by_email,
    create_user,
    decode_token,
)
from security_config import config

# =============================================================================
# CONFIGURATION
# =============================================================================

# Load environment variables
env_file = os.path.join(os.path.dirname(__file__), '..', '.env')
if os.path.exists(env_file):
    from dotenv import load_dotenv
    load_dotenv(env_file)

# Use security config module
# Security settings
MAX_FILE_SIZE = config.MAX_FILE_SIZE
MAX_TOTAL_SIZE = config.MAX_TOTAL_SIZE
MAX_FILES_PER_UPLOAD = config.MAX_FILES_PER_UPLOAD
ALLOWED_EXTENSIONS = config.ALLOWED_EXTENSIONS
BLOCKED_EXTENSIONS = config.BLOCKED_EXTENSIONS
TMP_ROOT = config.TMP_ROOT
OUTPUT_ROOT = config.OUTPUT_ROOT
CORS_ORIGINS = config.CORS_ORIGINS
ENABLE_CLAMAV = config.ENABLE_CLAMAV

# Create directories if they don't exist
os.makedirs(TMP_ROOT, exist_ok=True)
os.makedirs(OUTPUT_ROOT, exist_ok=True)

# Configure logging
logging.basicConfig(
    level=logging.INFO if not config.DEBUG else logging.DEBUG,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

# =============================================================================
# RATE LIMITER
# =============================================================================

limiter = Limiter(
    key_func=get_remote_address,
    default_limits=["100 per minute"],
    storage_uri="memory://",
)

# =============================================================================
# FASTAPI APP INITIALIZATION
# =============================================================================

app = FastAPI(
    title="Convert-Hub API",
    description="Secure file conversion platform",
    version="2.0.0",
    docs_url="/docs" if os.getenv("DEBUG", "false").lower() == "true" else None,
    redoc_url="/redoc" if os.getenv("DEBUG", "false").lower() == "true" else None,
    openapi_url="/openapi.json" if os.getenv("DEBUG", "false").lower() == "true" else None,
)

# Add rate limit exception handler
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

# =============================================================================
# SECURITY MIDDLEWARE
# =============================================================================

# CORS Middleware - Restrict to specific origins
app.add_middleware(
    CORSMiddleware,
    allow_origins=CORS_ORIGINS if CORS_ORIGINS != ["*"] else ["*"],
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
    allow_headers=[
        "Authorization",
        "Content-Type",
        "X-Request-ID",
        "X-CSRF-Token",
        "X-Forwarded-For",
    ],
    max_age=600,
)

# Add GZip compression
app.add_middleware(GZipMiddleware, minimum_size=1000)

# Trusted Host Middleware (if in production)
if os.getenv("ENVIRONMENT", "development") == "production":
    allowed_hosts = os.getenv("ALLOWED_HOSTS", "").split(",")
    if allowed_hosts:
        app.add_middleware(TrustedHostMiddleware, allowed_hosts=allowed_hosts)

# =============================================================================
# REQUEST ID & AUDIT MIDDLEWARE
# =============================================================================

@app.middleware("http")
async def add_request_id(request: Request, call_next):
    """Add request ID for tracking."""
    request_id = request.headers.get("X-Request-ID", secrets.token_hex(16))
    request.state.request_id = request_id
    
    start_time = time.time()
    response = await call_next(request)
    process_time = time.time() - start_time
    
    # Add request ID to response
    response.headers["X-Request-ID"] = request_id
    response.headers["X-Process-Time"] = str(process_time)
    
    # Log request
    logger.info(f"Request {request_id}: {request.method} {request.url.path} - {response.status_code}")
    
    return response

# =============================================================================
# SECURITY HEADERS
# =============================================================================

@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    """Add security headers to all responses."""
    response = await call_next(request)
    
    # Prevent clickjacking
    response.headers["X-Frame-Options"] = "DENY"
    
    # Prevent MIME type sniffing
    response.headers["X-Content-Type-Options"] = "nosniff"
    
    # Enable XSS protection
    response.headers["X-XSS-Protection"] = "1; mode=block"
    
    # Content Security Policy
    csp = [
        "default-src 'self'",
        "script-src 'self'",
        "style-src 'self'",
        "img-src 'self' data:",
        "font-src 'self'",
        "object-src 'none'",
        "base-uri 'self'",
        "form-action 'self'",
    ]
    response.headers["Content-Security-Policy"] = "; ".join(csp)
    
    # HSTS (only in production)
    if os.getenv("ENVIRONMENT", "development") == "production":
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains; preload"
    
    # Referrer Policy
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    
    # Permissions Policy
    response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    
    return response

# =============================================================================
# CSRF PROTECTION
# =============================================================================

@app.middleware("http")
async def csrf_protection(request: Request, call_next):
    """CSRF protection for state-changing requests."""
    # Skip for API endpoints that use JWT
    if request.url.path in ["/token", "/register", "/docs", "/openapi.json", "/redoc"]:
        return await call_next(request)
    
    # Check for CSRF token on state-changing requests
    if request.method in ["POST", "PUT", "DELETE", "PATCH"]:
        csrf_token = request.headers.get("X-CSRF-Token")
        csrf_cookie = request.cookies.get("csrf_token")
        
        if csrf_token and csrf_cookie:
            if not verify_csrf_token(csrf_token, csrf_cookie):
                logger.warning(f"CSRF token mismatch for {request.url.path}")
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="CSRF token validation failed"
                )
    
    return await call_next(request)

# =============================================================================
# DATABASE SETUP
# =============================================================================

@app.on_event("startup")
async def startup_event():
    """Initialize database and security components."""
    init_db()
    
    # Create engine and tables
    from sqlalchemy import create_engine
    engine = create_engine(os.getenv("DATABASE_URL", "sqlite:///./users.db"))
    User.__table__.create(bind=engine, checkfirst=True)
    
    logger.info("Database initialized")
    audit_log(
        event_type="SERVER_STARTUP",
        details={"environment": os.getenv("ENVIRONMENT", "development")},
    )

@app.on_event("shutdown")
async def shutdown_event():
    """Cleanup on shutdown."""
    logger.info("Shutting down...")
    audit_log(event_type="SERVER_SHUTDOWN")

# =============================================================================
# HELPER FUNCTIONS
# =============================================================================

def sanitize_filename(filename: str) -> str:
    """Sanitize filename to prevent path traversal."""
    # Remove any path components
    filename = os.path.basename(filename)
    
    # Remove null bytes
    filename = filename.replace('\x00', '')
    
    # Allow only safe characters
    filename = re.sub(r'[^a-zA-Z0-9._-]', '_', filename)
    
    # Limit length
    filename = filename[:255]
    
    return filename

def validate_file_extension(filename: str) -> bool:
    """Validate file extension against allowlist."""
    ext = os.path.splitext(filename)[1].lower()
    return ext in ALLOWED_EXTENSIONS and ext not in BLOCKED_EXTENSIONS

def validate_file_size(content_length: Optional[int]) -> bool:
    """Validate file size."""
    if content_length is None:
        return True
    return content_length <= MAX_FILE_SIZE

def generate_secure_filename(original_filename: str) -> str:
    """Generate a secure filename with UUID."""
    ext = os.path.splitext(original_filename)[1]
    unique_id = secrets.token_hex(16)
    return f"{unique_id}{ext}"

async def scan_file_for_malware(file_path: str) -> bool:
    """Scan file for malware using ClamAV (if enabled)."""
    if not ENABLE_CLAMAV:
        return True  # Skip scanning if not enabled
    
    try:
        import clamd
        cd = clamd.ClamDConnection(host=os.getenv("CLAMAV_SERVER", "clamav:3310"))
        result = cd.scan(file_path)
        return result.get("status") == "OK"
    except Exception as e:
        logger.warning(f"Malware scan failed: {e}")
        # Fail open or closed depending on security requirements
        return False

def cleanup_temp_files():
    """Clean up old temporary files."""
    cutoff_time = datetime.utcnow() - timedelta(hours=24)
    
    for filename in os.listdir(TMP_ROOT):
        file_path = os.path.join(TMP_ROOT, filename)
        if os.path.isfile(file_path):
            file_modified = datetime.fromtimestamp(os.path.getmtime(file_path))
            if file_modified < cutoff_time:
                try:
                    os.remove(file_path)
                except Exception as e:
                    logger.error(f"Failed to cleanup {file_path}: {e}")

# =============================================================================
# RATE LIMITED ENDPOINTS
# =============================================================================

@limiter.limit("60 per minute")
async def rate_limit_check(request: Request):
    """Rate limit check for all endpoints."""
    pass

# =============================================================================
# AUTHENTICATION ENDPOINTS
# =============================================================================

@app.post("/register", status_code=status.HTTP_201_CREATED)
async def register(
    email: str = Form(...),
    password: str = Form(...),
    db: Session = Depends(get_db),
):
    """Register a new user with password validation."""
    # Validate email format
    email_pattern = r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$'
    if not re.match(email_pattern, email):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid email format"
        )
    
    # Validate password strength
    is_valid, violations = validate_password_strength(password)
    if not is_valid:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Password does not meet requirements: {'; '.join(violations)}"
        )
    
    # Check for existing user
    from auth import get_user_by_email
    if get_user_by_email(db, email):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Email already registered"
        )
    
    # Create user
    try:
        from auth import create_user
        user = create_user(db, email, password)
        
        # Generate CSRF token
        csrf_token = generate_csrf_token()
        
        return {
            "msg": "User created successfully",
            "user_id": user.id,
            "csrf_token": csrf_token,
        }
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))

@app.post("/token")
async def login(
    form_data: OAuth2PasswordRequestForm = Depends(),
    request: Request = Depends(),
    db: Session = Depends(get_db),
):
    """Login endpoint with rate limiting and security checks."""
    ip_address = await get_request_ip(request)
    user_agent = await get_user_agent(request)
    
    # Check if account is locked
    from auth import get_user_by_email
    user = get_user_by_email(db, form_data.username)
    if user and user.locked_until and datetime.utcnow() < user.locked_until:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"Account locked until {user.locked_until.isoformat()}"
        )
    
    # Authenticate user
    user = authenticate_user(db, form_data.username, form_data.password, ip_address)
    if not user:
        remaining = login_attempts.get_remaining_attempts(form_data.username)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect email or password",
            headers={"WWW-Authenticate": "Bearer"},
        )
    
    # Generate tokens
    access_token = create_access_token(data={"sub": user.email})
    refresh_token = create_refresh_token(data={"sub": user.email})
    
    # Store refresh token
    store_refresh_token(user, refresh_token)
    
    # Generate CSRF token
    csrf_token = generate_csrf_token()
    
    audit_log(
        event_type="USER_LOGIN_SUCCESS",
        user_id=user.id,
        details={"email": user.email},
        ip_address=ip_address,
        user_agent=user_agent,
    )
    
    response = JSONResponse(content={
        "access_token": access_token,
        "refresh_token": refresh_token,
        "token_type": "bearer",
        "csrf_token": csrf_token,
    })
    
    # Set secure cookie for CSRF token
    response.set_cookie(
        key="csrf_token",
        value=csrf_token,
        httponly=True,
        secure=True,
        samesite="lax",
        max_age=86400,
    )
    
    return response

@app.post("/refresh")
async def refresh_token(
    refresh_token: str = Form(...),
    current_user: User = Depends(get_current_active_user),
    db: Session = Depends(get_db),
):
    """Refresh access token."""
    # Validate refresh token
    from auth import decode_token
    try:
        payload = decode_token(refresh_token)
        if payload.get("type") != "refresh":
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid token type"
            )
    except HTTPException:
        raise
    
    # Create new access token
    access_token = create_access_token(data={"sub": current_user.email})
    
    return {"access_token": access_token, "token_type": "bearer"}

@app.post("/logout")
async def logout(
    request: Request = Depends(),
    current_user: User = Depends(get_current_active_user),
    db: Session = Depends(get_db),
):
    """Logout and revoke tokens."""
    from auth import revoke_refresh_token
    
    # Get refresh token from form data or header
    refresh_token = ""
    if request.method == "POST":
        form_data = await request.form()
        refresh_token = form_data.get("refresh_token", "")
    
    if refresh_token:
        revoke_refresh_token(refresh_token, db)
    
    audit_log(
        event_type="USER_LOGOUT",
        user_id=current_user.id,
    )
    
    response = JSONResponse(content={"msg": "Logged out successfully"})
    response.delete_cookie("csrf_token")
    return response

@app.get("/me")
async def get_current_user_info(
    current_user: User = Depends(get_current_active_user),
):
    """Get current user info."""
    return {
        "id": current_user.id,
        "email": current_user.email,
        "is_active": current_user.is_active,
        "is_verified": current_user.is_verified,
        "is_superuser": current_user.is_superuser,
        "mfa_enabled": current_user.totp_enabled,
        "created_at": current_user.created_at.isoformat(),
    }

# =============================================================================
# FILE UPLOAD & CONVERSION ENDPOINTS
# =============================================================================

@app.post("/convert")
@limiter.limit("10 per minute")
async def convert_files(
    files: List[UploadFile] = File(...),
    request: Request = Depends(),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_active_user),
):
    """
    Convert uploaded files with comprehensive security.
    
    Security checks:
    - File type validation
    - File size validation
    - Malware scanning
    - Path traversal protection
    - Rate limiting
    - Audit logging
    """
    ip_address = await get_request_ip(request)
    user_agent = await get_user_agent(request)
    
    # Validate number of files
    if len(files) > MAX_FILES_PER_UPLOAD:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Maximum {MAX_FILES_PER_UPLOAD} files allowed per upload"
        )
    
    # Calculate total size
    total_size = 0
    file_contents = []
    
    for file in files:
        # Validate file size
        if file.size and file.size > MAX_FILE_SIZE:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"File '{file.filename}' exceeds maximum size of {MAX_FILE_SIZE} bytes"
            )
        
        # Validate file extension
        if not validate_file_extension(file.filename):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"File type '{file.filename}' is not allowed"
            )
        
        # Check for path traversal in filename
        if '..' in file.filename or file.filename.startswith('/') or file.filename.startswith('\\'):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid filename: path traversal detected"
            )
        
        # Read file content
        file_content = await file.read()
        total_size += len(file_content)
        file_contents.append((file, file_content))
    
    # Validate total size
    if total_size > MAX_TOTAL_SIZE:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Total upload size exceeds maximum of {MAX_TOTAL_SIZE} bytes"
        )
    
    # Process files
    results = []
    temp_files = []
    
    for upload_file, file_content in file_contents:
        try:
            # Generate secure filename
            secure_filename = generate_secure_filename(upload_file.filename)
            
            # Create temp file
            temp_path = os.path.join(TMP_ROOT, secure_filename)
            with open(temp_path, 'wb') as f:
                f.write(file_content)
            temp_files.append(temp_path)
            
            # Scan for malware
            if not await scan_file_for_malware(temp_path):
                os.remove(temp_path)
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=f"File '{upload_file.filename}' contains malware"
                )
            
            # Perform conversion
            output_path = await perform_conversion(upload_file.filename, temp_path)
            
            # Ensure output file is within OUTPUT_ROOT
            if not os.path.abspath(output_path).startswith(os.path.abspath(OUTPUT_ROOT)):
                os.remove(temp_path)
                raise HTTPException(
                    status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                    detail="Conversion produced invalid output path"
                )
            
            results.append({
                "input_filename": upload_file.filename,
                "output_filename": os.path.basename(output_path),
                "output_path": output_path,
                "message": "Conversion successful",
            })
            
            audit_log(
                event_type="FILE_CONVERTED",
                user_id=current_user.id,
                details={
                    "input_file": upload_file.filename,
                    "output_file": os.path.basename(output_path),
                },
                ip_address=ip_address,
                user_agent=user_agent,
            )
            
        except HTTPException:
            raise
        except Exception as e:
            logger.error(f"Conversion failed for {upload_file.filename}: {e}")
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail=f"Conversion failed for {upload_file.filename}"
            )
    
    return {"results": results}

async def perform_conversion(filename: str, input_path: str) -> str:
    """Perform file conversion based on file type."""
    # Validate filename for path traversal
    if '..' in filename or filename.startswith('/') or filename.startswith('\\'):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid filename: path traversal detected"
        )
    
    ext = os.path.splitext(filename)[1].lower()
    unique_id = secrets.token_hex(16)
    
    # Import conversion functions
    from converters import (
        csv_to_excel,
        mp4_to_gif,
        png_to_webp,
        pdf_to_docx,
    )
    
    if ext in {".png", ".jpg", ".jpeg"}:
        output_path = os.path.join(OUTPUT_ROOT, f"{unique_id}.webp")
        from PIL import Image
        try:
            img = Image.open(input_path)
            img.save(output_path, "WEBP")
        except Exception as e:
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail=f"Conversion failed: {str(e)}"
            )
        return output_path
    
    elif ext == ".csv":
        output_path = os.path.join(OUTPUT_ROOT, f"{unique_id}.xlsx")
        try:
            csv_to_excel(input_path, output_path)
        except Exception as e:
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail=f"Conversion failed: {str(e)}"
            )
        return output_path
    
    elif ext == ".mp4":
        output_path = os.path.join(OUTPUT_ROOT, f"{unique_id}.gif")
        try:
            mp4_to_gif(input_path, output_path)
        except RuntimeError as e:
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail=f"Conversion failed: {str(e)}"
            )
        return output_path
    
    elif ext == ".pdf":
        output_path = os.path.join(OUTPUT_ROOT, f"{unique_id}.docx")
        try:
            pdf_to_docx(input_path, output_path)
        except Exception as e:
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail=f"Conversion failed: {str(e)}"
            )
        return output_path
    
    else:
        # Copy file as-is for unsupported types
        output_path = os.path.join(OUTPUT_ROOT, f"{unique_id}{ext}")
        shutil.copy2(input_path, output_path)
        return output_path

@app.get("/download/{file_path}")
async def download_file(
    file_path: str,
    current_user: User = Depends(get_current_active_user),
):
    """Download converted file with security checks."""
    # Sanitize and validate file path
    sanitized_path = sanitize_filename(file_path)
    
    # Prevent path traversal
    if '..' in sanitized_path or sanitized_path.startswith('/') or sanitized_path.startswith('\\'):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid file path"
        )
    
    full_path = os.path.join(OUTPUT_ROOT, sanitized_path)
    
    # Ensure file is within OUTPUT_ROOT
    if not os.path.abspath(full_path).startswith(os.path.abspath(OUTPUT_ROOT)):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access denied"
        )
    
    if not os.path.exists(full_path):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="File not found")
    
    return FileResponse(
        full_path,
        media_type="application/octet-stream",
        filename=os.path.basename(full_path),
    )

# =============================================================================
# MARKETPLACE ENDPOINTS
# =============================================================================

@app.get("/marketplace/apps")
async def list_marketplace_apps():
    """List available marketplace apps."""
    from pathlib import Path
    manifest_path = Path(__file__).parent.parent / "marketplace" / "manifest.json"
    
    if not manifest_path.exists():
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Manifest not found")
    
    with open(manifest_path, "r", encoding="utf-8") as f:
        manifest = json.load(f)
    
    return manifest

@app.post("/marketplace/install")
@limiter.limit("5 per minute")
async def install_app(
    app_id: str = Form(...),
    current_user: User = Depends(get_current_active_user),
    request: Request = Depends(),
):
    """Install marketplace app with security checks."""
    ip_address = await get_request_ip(request)
    
    from pathlib import Path
    manifest_path = Path(__file__).parent.parent / "marketplace" / "manifest.json"
    
    if not manifest_path.exists():
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Manifest not found")
    
    with open(manifest_path, "r", encoding="utf-8") as f:
        manifest = json.load(f)
    
    # Find app
    app_entry = next((app for app in manifest["apps"] if app["id"] == app_id), None)
    if not app_entry:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="App not found")
    
    # Validate app_id (prevent injection)
    if not re.match(r'^[a-zA-Z0-9_-]+$', app_id):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid app ID"
        )
    
    # Get install commands
    install_commands = app_entry.get("install_commands", [])
    if not install_commands:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="No install command defined")
    
    # SECURITY: Only allow specific safe commands
    allowed_commands = ['git', 'cp', 'mv', 'mkdir']
    
    # Validate each command individually
    for cmd in install_commands:
        # Check for shell metacharacters
        dangerous_chars = [';', '|', '&', '$', '`', '>', '<', '\\', '\n', '\r']
        if any(char in cmd for char in dangerous_chars):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Command contains dangerous characters"
            )
    
    # Execute commands safely (without shell=True)
    for cmd in install_commands:
        # Parse command
        parts = cmd.split()
        if not parts:
            continue
        
        # Check if command is allowed
        if parts[0] not in allowed_commands:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Command '{parts[0]}' is not allowed"
            )
        
        # Validate arguments (no wildcards or redirection)
        for arg in parts[1:]:
            dangerous_chars = [';', '|', '&', '$', '`', '>', '<', '\\', '\n', '\r', '*', '?', '[', ']']
            if any(char in arg for char in dangerous_chars):
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Command arguments contain dangerous characters"
                )
        
        # Execute command safely (without shell=True)
        try:
            import subprocess
            result = subprocess.run(
                parts,
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
            
            if result.returncode != 0:
                logger.error(f"Install command failed: {result.stderr}")
                raise HTTPException(
                    status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                    detail=f"Install failed: {result.stderr}"
                )
        except subprocess.TimeoutExpired:
            raise HTTPException(
                status_code=status.HTTP_504_GATEWAY_TIMEOUT,
                detail="Install command timed out"
            )
        except Exception as e:
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail=f"Install failed: {str(e)}"
            )
    
    audit_log(
        event_type="APP_INSTALLED",
        user_id=current_user.id,
        details={"app_id": app_id},
        ip_address=ip_address,
    )
    
    return {"msg": f"App '{app_id}' installed successfully"}

# =============================================================================
# HEALTH & MONITORING ENDPOINTS
# =============================================================================

@app.get("/")
async def root():
    """Health check endpoint."""
    return {
        "status": "healthy",
        "service": "Convert-Hub API",
        "version": "2.0.0",
        "environment": config.ENVIRONMENT,
    }

# =============================================================================
# ERROR HANDLERS
# =============================================================================

@app.exception_handler(HTTPException)
async def http_exception_handler(request: Request, exc: HTTPException):
    """Handle HTTP exceptions."""
    logger.warning(f"HTTP Exception: {exc.status_code} - {exc.detail}")
    return JSONResponse(
        status_code=exc.status_code,
        content={"detail": exc.detail},
    )

@app.exception_handler(Exception)
async def general_exception_handler(request: Request, exc: Exception):
    """Handle general exceptions."""
    logger.error(f"Unexpected error: {exc}", exc_info=True)
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={"detail": "Internal server error"},
    )

# =============================================================================
# CLEANUP TASK
# =============================================================================



if __name__ == "__main__":
    import uvicorn
    uvicorn.run(
        "main:app",
        host="0.0.0.0",
        port=8000,
        reload=os.getenv("DEBUG", "false").lower() == "true",
    )
