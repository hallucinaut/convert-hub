#!/bin/bash
# Convert-Hub Startup Script

set -e

echo "=========================================="
echo "Convert-Hub Startup"
echo "=========================================="
echo ""

# Check if .env exists
if [[ ! -f ".env" ]]; then
    echo "Error: .env file not found"
    echo "Please copy .env.example to .env and configure it"
    exit 1
fi

# Check if SECRET_KEY is set
if ! grep -q "^SECRET_KEY=" .env; then
    echo "Error: SECRET_KEY not configured in .env"
    echo "Please generate a secure key: openssl rand -hex 64"
    exit 1
fi

# Check if REFRESH_SECRET_KEY is set
if ! grep -q "^REFRESH_SECRET_KEY=" .env; then
    echo "Error: REFRESH_SECRET_KEY not configured in .env"
    echo "Please generate a secure key: openssl rand -hex 64"
    exit 1
fi

# Create necessary directories
mkdir -p output tmp logs

# Start services
echo "Starting Convert-Hub services..."
echo ""

docker-compose up -d

echo ""
echo "=========================================="
echo "Convert-Hub is now running!"
echo "=========================================="
echo ""
echo "Services:"
echo "  - Backend API: http://localhost:8000"
echo "  - API Docs: http://localhost:8000/docs"
echo "  - Frontend: http://localhost"
echo ""
echo "To stop services: docker-compose down"
echo "To view logs: docker-compose logs -f"
