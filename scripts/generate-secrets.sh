#!/bin/bash
# Generate secure secrets for Convert-Hub

echo "=========================================="
echo "Convert-Hub Secret Generator"
echo "=========================================="
echo ""

# Generate SECRET_KEY
SECRET_KEY=$(openssl rand -hex 64)
echo "SECRET_KEY=${SECRET_KEY}"

# Generate REFRESH_SECRET_KEY
REFRESH_SECRET_KEY=$(openssl rand -hex 64)
echo "REFRESH_SECRET_KEY=${REFRESH_SECRET_KEY}"

# Generate DB_PASSWORD
DB_PASSWORD=$(openssl rand -base64 32)
echo "DB_PASSWORD=${DB_PASSWORD}"

echo ""
echo "=========================================="
echo "Copy these values to your .env file"
echo "=========================================="
echo ""
echo "SECRET_KEY=${SECRET_KEY}"
echo "REFRESH_SECRET_KEY=${REFRESH_SECRET_KEY}"
echo "DB_PASSWORD=${DB_PASSWORD}"
echo ""
echo "Example .env:"
echo ""
echo "SECRET_KEY=${SECRET_KEY}"
echo "REFRESH_SECRET_KEY=${REFRESH_SECRET_KEY}"
echo "DATABASE_URL=postgresql://user:${DB_PASSWORD}@localhost:5432/convert_hub"
