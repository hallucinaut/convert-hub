#!/bin/bash
# Convert-Hub Deployment Script

set -e

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

# Configuration

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"

# Default values
ENVIRONMENT="${ENVIRONMENT:-production}"
COMPOSE_FILE="${COMPOSE_FILE:-docker-compose.yml}"
BUILD="${BUILD:-true}"
RESTART="${RESTART:-true}"

# Helper functions

log_info() {
    echo -e "${BLUE}[INFO]${NC} $1"
}

log_success() {
    echo -e "${GREEN}[SUCCESS]${NC} $1"
}

log_warning() {
    echo -e "${YELLOW}[WARNING]${NC} $1"
}

log_error() {
    echo -e "${RED}[ERROR]${NC} $1"
}

check_command() {
    if ! command -v "$1" &> /dev/null; then
        log_error "$1 is not installed"
        exit 1
    fi
}

confirm() {
    read -p "$1 [y/N]: " -n 1 -r
    echo
    if [[ ! $REPLY =~ ^[Yy]$ ]]; then
        return 1
    fi
}

# Pre-deployment checks

log_info "Performing pre-deployment checks..."

# Check required commands
check_command docker
check_command docker-compose

# Check environment
if [ ! -f "$PROJECT_DIR/.env" ]; then
    log_warning ".env file not found. Creating from template..."
    cp "$PROJECT_DIR/.env.example" "$PROJECT_DIR/.env"
    log_warning "Please configure .env file before continuing"
    exit 1
fi

# Check for secure secrets
if grep -q "change-this-to-a-secure" "$PROJECT_DIR/.env"; then
    log_error "Default secrets found in .env file!"
    log_error "Please generate secure secrets before deployment"
    log_error ""
    log_error "Generate secrets with:"
    log_error "  openssl rand -hex 64 > .env"
    log_error "  echo \"SECRET_KEY=\$(openssl rand -hex 64)\" >> .env"
    log_error "  echo \"REFRESH_SECRET_KEY=\$(openssl rand -hex 64)\" >> .env"
    log_error "  echo \"REDIS_PASSWORD=\$(openssl rand -hex 32)\" >> .env"
    log_error "  echo \"DATABASE_PASSWORD=\$(openssl rand -hex 32)\" >> .env"
    exit 1
fi

log_success "Pre-deployment checks passed"
echo ""

# SSL certificate setup

log_info "Setting up SSL certificates..."

SSL_DIR="$PROJECT_DIR/docker/nginx-ssl"

if [ ! -d "$SSL_DIR" ]; then
    log_info "Creating SSL directory..."
    mkdir -p "$SSL_DIR"
fi

# Check if certificates exist
if [ ! -f "$SSL_DIR/convert-hub.crt" ] || [ ! -f "$SSL_DIR/convert-hub.key" ]; then
    log_warning "SSL certificates not found"
    
    if confirm "Generate self-signed certificates (use Let's Encrypt for production)?"; then
        log_info "Generating self-signed certificates..."
        openssl req -x509 -nodes -days 365 -newkey rsa:2048 \
            -keyout "$SSL_DIR/convert-hub.key" \
            -out "$SSL_DIR/convert-hub.crt" \
            -subj "/C=US/ST=State/L=City/O=Organization/CN=convert-hub.local" \
            2>/dev/null
        
        log_success "Self-signed certificates generated"
        log_warning "WARNING: Self-signed certificates are NOT suitable for production!"
        log_warning "Use Let's Encrypt or a CA-signed certificate for production"
    else
        log_error "SSL certificates required for production deployment"
        exit 1
    fi
else
    log_success "SSL certificates found"
fi

# Set secure permissions
chmod 600 "$SSL_DIR/convert-hub.key"
chmod 644 "$SSL_DIR/convert-hub.crt"
log_success "SSL certificate permissions set"
echo ""

# Directory setup

log_info "Setting up directories..."

# Create necessary directories
mkdir -p /var/tmp/convert-hub
mkdir -p /var/output/convert-hub
mkdir -p /var/log/convert-hub

# Set permissions
chown -R 1000:1000 /var/tmp/convert-hub
chown -R 1000:1000 /var/output/convert-hub
chown -R 1000:1000 /var/log/convert-hub
chmod -R 750 /var/tmp/convert-hub
chmod -R 750 /var/output/convert-hub
chmod -R 750 /var/log/convert-hub

log_success "Directories created and configured"
echo ""

# Backup existing deployment

if [ "$RESTART" = "true" ]; then
    log_info "Checking for existing deployment..."
    
    if docker-compose -f "$PROJECT_DIR/$COMPOSE_FILE" ps | grep -q "Up"; then
        log_warning "Existing deployment found"
        
        if confirm "Backup existing deployment?"; then
            BACKUP_DIR="$PROJECT_DIR/backups/$(date +%Y%m%d_%H%M%S)"
            mkdir -p "$BACKUP_DIR"
            
            log_info "Creating backup at $BACKUP_DIR..."
            docker-compose -f "$PROJECT_DIR/$COMPOSE_FILE" down
            docker-compose -f "$PROJECT_DIR/$COMPOSE_FILE" config > "$BACKUP_DIR/docker-compose.yml"
            
            # Backup volumes if they exist
            if docker volume ls | grep -q "convert-hub"; then
                log_info "Backing up volumes..."
                docker volume ls -q | grep "convert-hub" | while read volume; do
                    docker run --rm -v "$volume":/data -v "$BACKUP_DIR/volumes":/backup alpine tar czf "/backup/$volume.tar.gz" /data
                done
            fi
            
            log_success "Backup created at $BACKUP_DIR"
        fi
    fi
fi
echo ""

# Build and deploy

log_info "Building and deploying Convert-Hub..."

cd "$PROJECT_DIR"

if [ "$BUILD" = "true" ]; then
    log_info "Building Docker images..."
    docker-compose -f "$COMPOSE_FILE" build --no-cache
    
    log_success "Docker images built"
fi

if [ "$RESTART" = "true" ]; then
    log_info "Starting services..."
    docker-compose -f "$COMPOSE_FILE" up -d
    
    log_success "Services started"
else
    log_info "Starting services..."
    docker-compose -f "$COMPOSE_FILE" start
    
    log_success "Services started"
fi
echo ""

# Health checks

log_info "Performing health checks..."

# Wait for services to be ready
log_info "Waiting for services to be ready..."
sleep 10

# Check backend health
log_info "Checking backend health..."
for i in {1..30}; do
    if curl -s -f http://localhost:8000/health >/dev/null 2>&1; then
        log_success "Backend is healthy"
        break
    fi
    if [ $i -eq 30 ]; then
        log_error "Backend health check failed after 30 attempts"
    fi
    sleep 1
done

# Check frontend health
log_info "Checking frontend health..."
for i in {1..30}; do
    if curl -s -f http://localhost/health >/dev/null 2>&1; then
        log_success "Frontend is healthy"
        break
    fi
    if [ $i -eq 30 ]; then
        log_error "Frontend health check failed after 30 attempts"
    fi
    sleep 1
done
echo ""

# Post-deployment tasks

log_info "Performing post-deployment tasks..."

# Update ClamAV signatures (if enabled)
if docker-compose -f "$COMPOSE_FILE" ps | grep -q "clamav"; then
    log_info "Updating ClamAV virus definitions..."
    docker-compose -f "$COMPOSE_FILE" exec -T clamav freshclam
    
    log_success "ClamAV definitions updated"
fi

# Create admin user (if needed)
# This would typically be done through the API

log_success "Post-deployment tasks completed"
echo ""

# Summary

echo "=========================================="
echo "  Deployment Complete!"
echo "=========================================="
echo ""
echo "  Services:"
echo "    - Frontend: http://localhost"
echo "    - Backend API: http://localhost:8000"
echo "    - API Docs: http://localhost:8000/docs"
echo ""
echo "  Logs:"
echo "    docker-compose -f $COMPOSE_FILE logs -f"
echo ""
echo "  Health Check:"
echo "    curl http://localhost:8000/health"
echo ""
echo "  Security:"
echo "    - SSL certificates: $SSL_DIR"
echo "    - Audit logs: /var/log/convert-hub/audit.log"
echo "    - File storage: /var/output/convert-hub"
echo ""
echo -e "${GREEN}Deployment successful!${NC}"
echo ""

# Run security check
if confirm "Run security checks?"; then
    log_info "Running security checks..."
    chmod +x "$PROJECT_DIR/scripts/security-check.sh"
    cd "$PROJECT_DIR"
    bash "$PROJECT_DIR/scripts/security-check.sh"
fi
