#!/bin/bash
# Convert-Hub Security Check Script
# This script performs security checks on the application

set -e

echo "=========================================="
echo "Convert-Hub Security Check"
echo "=========================================="
echo ""

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

PASS_COUNT=0
FAIL_COUNT=0
WARN_COUNT=0

check_pass() {
    echo -e "${GREEN}[PASS]${NC} $1"
    ((PASS_COUNT++))
}

check_fail() {
    echo -e "${RED}[FAIL]${NC} $1"
    ((FAIL_COUNT++))
}

check_warn() {
    echo -e "${YELLOW}[WARN]${NC} $1"
    ((WARN_COUNT++))
}

# Check 1: Environment file exists
if [[ -f ".env" ]]; then
    check_warn "Environment file .env exists (ensure it's not committed to version control)"
else
    check_warn "Environment file .env does not exist"
fi

# Check 2: .env.example exists
if [[ -f ".env.example" ]]; then
    check_pass ".env.example template exists"
else
    check_fail ".env.example template missing"
fi

# Check 3: SECRET_KEY is set
if [[ -f ".env" ]] && grep -q "^SECRET_KEY=" .env; then
    SECRET_KEY=$(grep "^SECRET_KEY=" .env | cut -d'=' -f2)
    if [[ ${#SECRET_KEY} -ge 32 ]]; then
        check_pass "SECRET_KEY is properly configured (${#SECRET_KEY} chars)"
    else
        check_fail "SECRET_KEY is too short (${#SECRET_KEY} chars, minimum 32)"
    fi
else
    check_fail "SECRET_KEY not configured"
fi

# Check 4: REFRESH_SECRET_KEY is set
if [[ -f ".env" ]] && grep -q "^REFRESH_SECRET_KEY=" .env; then
    REFRESH_SECRET_KEY=$(grep "^REFRESH_SECRET_KEY=" .env | cut -d'=' -f2)
    if [[ ${#REFRESH_SECRET_KEY} -ge 32 ]]; then
        check_pass "REFRESH_SECRET_KEY is properly configured (${#REFRESH_SECRET_KEY} chars)"
    else
        check_fail "REFRESH_SECRET_KEY is too short (${#REFRESH_SECRET_KEY} chars, minimum 32)"
    fi
else
    check_fail "REFRESH_SECRET_KEY not configured"
fi

# Check 5: Database URL is configured
if [[ -f ".env" ]] && grep -q "^DATABASE_URL=" .env; then
    DB_URL=$(grep "^DATABASE_URL=" .env | cut -d'=' -f2-)
    if [[ "$DB_URL" == *"sqlite"* ]]; then
        check_warn "SQLite database configured (not recommended for production)"
    else
        check_pass "PostgreSQL database configured"
    fi
else
    check_fail "DATABASE_URL not configured"
fi

# Check 6: CORS configuration
if [[ -f ".env" ]]; then
    CORS=$(grep "^CORS_ORIGINS=" .env | cut -d'=' -f2)
    if [[ "$CORS" == *"*"* ]]; then
        if [[ "$ENVIRONMENT" == "production" ]]; then
            check_fail "CORS allows all origins in production"
        else
            check_warn "CORS allows all origins (OK for development)"
        fi
    else
        check_pass "CORS configured with specific origins"
    fi
fi

# Check 7: Debug mode
if [[ -f ".env" ]]; then
    DEBUG=$(grep "^DEBUG=" .env | cut -d'=' -f2)
    if [[ "$DEBUG" == "true" ]]; then
        if [[ "$ENVIRONMENT" == "production" ]]; then
            check_fail "Debug mode enabled in production"
        else
            check_warn "Debug mode enabled (OK for development)"
        fi
    else
        check_pass "Debug mode disabled"
    fi
fi

# Check 8: Blocked extensions configured
if [[ -f ".env" ]] && grep -q "^BLOCKED_EXTENSIONS=" .env; then
    check_pass "Blocked file extensions configured"
else
    check_warn "Blocked file extensions not configured"
fi

# Check 9: File size limits
if [[ -f ".env" ]] && grep -q "^MAX_FILE_SIZE=" .env; then
    MAX_SIZE=$(grep "^MAX_FILE_SIZE=" .env | cut -d'=' -f2)
    if [[ $MAX_SIZE -gt 104857600 ]]; then
        check_warn "File size limit is large (${MAX_SIZE} bytes)"
    else
        check_pass "File size limit is reasonable"
    fi
else
    check_warn "MAX_FILE_SIZE not configured"
fi

# Check 10: Rate limiting
if [[ -f ".env" ]] && grep -q "^MAX_LOGIN_ATTEMPTS=" .env; then
    MAX_ATTEMPTS=$(grep "^MAX_LOGIN_ATTEMPTS=" .env | cut -d'=' -f2)
    if [[ $MAX_ATTEMPTS -le 5 ]]; then
        check_pass "Login rate limiting configured"
    else
        check_warn "Login rate limiting too permissive ($MAX_ATTEMPTS attempts)"
    fi
else
    check_warn "MAX_LOGIN_ATTEMPTS not configured"
fi

# Check 11: Security headers
if [[ -f ".env" ]] && grep -q "^ENABLE_SECURITY_HEADERS=true" .env; then
    check_pass "Security headers enabled"
else
    check_warn "Security headers may not be enabled"
fi

# Check 12: Audit logging
if [[ -f ".env" ]] && grep -q "^AUDIT_LOG_ENABLED=true" .env; then
    check_pass "Audit logging enabled"
else
    check_warn "Audit logging not enabled"
fi

# Check 13: Malware scanning
if [[ -f ".env" ]] && grep -q "^ENABLE_CLAMAV=true" .env; then
    check_pass "Malware scanning enabled"
else
    check_warn "Malware scanning not enabled (optional)"
fi

# Check 14: Requirements.txt exists
if [[ -f "backend/requirements.txt" ]]; then
    check_pass "Backend requirements.txt exists"
else
    check_fail "Backend requirements.txt missing"
fi

# Check 15: Check for dangerous patterns in code
echo ""
echo "Checking code for security issues..."
echo ""

if grep -r "shell=True" backend/ 2>/dev/null; then
    check_fail "Found shell=True usage in backend code"
else
    check_pass "No shell=True usage found in backend"
fi

if grep -r "eval(" backend/ frontend/ 2>/dev/null | grep -v ".pyc"; then
    check_fail "Found eval() usage"
else
    check_pass "No eval() usage found"
fi

# Summary
echo ""
echo "=========================================="
echo "Security Check Summary"
echo "=========================================="
echo -e "Passed: ${GREEN}$PASS_COUNT${NC}"
echo -e "Failed: ${RED}$FAIL_COUNT${NC}"
echo -e "Warnings: ${YELLOW}$WARN_COUNT${NC}"
echo ""

if [[ $FAIL_COUNT -gt 0 ]]; then
    echo -e "${RED}Security check failed! Please fix the issues above.${NC}"
    exit 1
elif [[ $WARN_COUNT -gt 0 ]]; then
    echo -e "${YELLOW}Security check completed with warnings.${NC}"
    exit 0
else
    echo -e "${GREEN}Security check passed!${NC}"
    exit 0
fi
