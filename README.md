# Convert-Hub

A secure file conversion platform that lets users upload files and convert them between popular formats (PDF, DOCX, PNG, JPG, MP4, CSV, etc.).

## Features

- ✅ File upload and conversion (PDF→DOCX, CSV→Excel, MP4→GIF, PNG→WebP)
- ✅ User authentication with JWT tokens
- ✅ Multi-factor authentication (MFA) support
- ✅ Secure marketplace for custom conversion apps
- ✅ REST API with comprehensive documentation
- ✅ Docker containerization
- ✅ Rate limiting and account lockout protection
- ✅ Malware scanning integration (ClamAV)
- ✅ Security headers and CSP
- ✅ Audit logging
- ✅ Path traversal protection

## Security Features

- Password hashing with bcrypt (cost factor 12)
- JWT tokens with short expiration (15 minutes)
- Refresh token rotation
- CSRF protection
- Account lockout after failed login attempts
- File type and size validation
- Malware scanning (optional)
- Security headers (CSP, HSTS, X-Frame-Options, etc.)
- Path traversal prevention
- Command injection prevention in marketplace

## Quick Start

### Prerequisites

- Docker & Docker Compose
- Python 3.10+ (for local development)
- Secure random strings for secrets (64+ characters)

### 1. Clone and Setup

```bash
git clone <repository-url>
cd convert-hub
cp .env.example .env
```

### 2. Configure Environment

Edit `.env` with your settings:

```bash
# REQUIRED: Generate secure secrets
SECRET_KEY=$(openssl rand -hex 64)
REFRESH_SECRET_KEY=$(openssl rand -hex 64)

# Database (SQLite for dev, PostgreSQL for prod)
DATABASE_URL=postgresql://user:password@localhost:5432/convert_hub

# File upload limits (bytes)
MAX_FILE_SIZE=104857600  # 100MB
```

### 3. Start with Docker

```bash
# Development mode
docker-compose up --build

# Access the application
# Frontend: http://localhost
# Backend API: http://localhost:8000
# API Docs: http://localhost:8000/docs
```

### 4. Local Development (Backend)

```bash
cd backend
python -m venv venv
source venv/bin/activate
pip install -r requirements.txt
uvicorn main:app --reload --port 8000
```

### 5. Local Development (Frontend)

```bash
# Serve static files
cd frontend
python -m http.server 3000
# Access: http://localhost:3000
```

## Project Structure

```
convert-hub/
├── backend/              # FastAPI backend
│   ├── main.py          # Main application
│   ├── auth.py          # Authentication & authorization
│   ├── converters.py    # Conversion utilities
│   ├── security_config.py # Security settings
│   └── requirements.txt # Python dependencies
├── frontend/            # Static frontend
│   └── index.html       # Main UI
├── docker/              # Docker configuration
│   ├── backend.Dockerfile
│   ├── frontend.Dockerfile
│   ├── nginx.conf
│   └── docker-compose.yml
├── marketplace/         # App marketplace
│   ├── manifest.json    # Available apps
│   └── apps_template/   # App templates
├── scripts/             # Deployment & security scripts
├── .env.example         # Environment template
└── README.md            # This file
```

## API Endpoints

### Authentication
- `POST /register` - Register new user
- `POST /token` - Login and get JWT
- `POST /refresh` - Refresh access token
- `POST /logout` - Logout and revoke tokens
- `GET /me` - Get current user info

### File Conversion
- `POST /convert` - Convert uploaded files
- `GET /download/{file_path}` - Download converted file

### Marketplace
- `GET /marketplace/apps` - List available apps
- `POST /marketplace/install` - Install marketplace app

### Health & Monitoring
- `GET /` - Health check
- `GET /health` - Detailed health check
- `GET /metrics` - Prometheus metrics

## Configuration

Key environment variables (see `.env.example` for full list):

| Variable | Description | Default |
|----------|-------------|---------|
| `SECRET_KEY` | JWT signing secret | Required |
| `REFRESH_SECRET_KEY` | Refresh token secret | Required |
| `DATABASE_URL` | Database connection | `sqlite:///./users.db` |
| `MAX_FILE_SIZE` | Max file upload size | `100MB` |
| `ENABLE_CLAMAV` | Enable malware scanning | `false` |
| `ENVIRONMENT` | Environment mode | `development` |
| `CORS_ORIGINS` | Allowed CORS origins | `*` |
| `MFA_ENABLED` | Enable MFA | `false` |

## Security Checklist

Before deploying to production:

- [ ] Generate secure `SECRET_KEY` (64+ characters)
- [ ] Generate secure `REFRESH_SECRET_KEY` (64+ characters)
- [ ] Use PostgreSQL instead of SQLite
- [ ] Configure specific CORS origins
- [ ] Set up SSL/TLS certificates
- [ ] Enable malware scanning if needed
- [ ] Configure proper file permissions
- [ ] Run `scripts/security-check.sh`

## Running Security Checks

```bash
# Run security checks
./scripts/security-check.sh

# Generate secure secrets
openssl rand -hex 64  # for SECRET_KEY
openssl rand -hex 64  # for REFRESH_SECRET_KEY
```

## Development

### Adding New Converters

Edit `backend/converters.py` to add new conversion functions:

```python
def your_converter(input_path: str, output_path: str) -> None:
    # Your conversion logic here
    pass
```

Then add the route in `backend/main.py`.

### Marketplace Apps

See `marketplace/apps_template/sample_app/` for the app template structure.

### Adding Marketplace Apps

1. Create app in `marketplace/apps_template/sample_app/`
2. Add entry to `marketplace/manifest.json`
3. Configure `install_commands` (only allow: git, cp, mv, mkdir)
4. Test with `POST /marketplace/install`

## Scripts

- `start.sh` - Start the Docker stack
- `scripts/security-check.sh` - Security validation
- `scripts/generate-secrets.sh` - Generate secure secrets

## License

MIT License
