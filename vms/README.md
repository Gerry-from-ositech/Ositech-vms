# VMS - Vulnerability Management System

A modern web-based vulnerability management system for tracking and triaging CVEs (Common Vulnerabilities and Exposures) across software projects.

![Python](https://img.shields.io/badge/python-3.9+-blue.svg)
![Reflex](https://img.shields.io/badge/reflex-0.8.21-purple.svg)
![PostgreSQL](https://img.shields.io/badge/postgresql-15+-blue.svg)
![License](https://img.shields.io/badge/license-MIT-green.svg)

![alt text](rx_vms.png "Title")

## Features

- **CVE Scanning**: Automatically scan software packages for vulnerabilities using the NVD (National Vulnerability Database) API
- **Multi-Project Support**: Manage multiple projects with separate CVE databases
- **Intelligent Triage Workflow**:
  - Four-state workflow: Unfixed, Fixed, Filtered, Ignored
  - Linux kernel component lookup for automatic filtering
  - Bulk operations and smart defaults
- **Interactive UI**:
  - Reactive web interface built with Reflex
  - Draggable modal dialogs
  - Real-time status updates during scans
- **Report Generation**: Generate HTML vulnerability reports with detailed statistics
- **Project Dependency Graph**: Interactive HTML package dependency visualization
- **User Management**: Role-based access control with multi-user support
- **Scan History**: Track all CVE scans with historical data

## Tech Stack

- **Frontend**: [Reflex](https://reflex.dev/) - Python-based reactive web framework
- **Backend**: FastAPI, Python AsyncIO
- **Database**: PostgreSQL with SQLAlchemy ORM
- **CVE Data Source**: NIST NVD API
- **Real-time Updates**: WebSockets (Socket.IO)

## Prerequisites

- Python 3.9 or higher
- PostgreSQL 15 or higher
- NVD API Key (get one from [NIST NVD](https://nvd.nist.gov/developers))

## Installation

### 1. Clone the Repository

```bash
git clone https://github.com/yourusername/vms.git
cd vms
```

### 2. Create Virtual Environment

```bash
python3 -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate
```

### 3. Install Dependencies

```bash
pip install -r requirements.txt
```

### 4. Set Up PostgreSQL Database
#### Database Setup
```bash
# Install PostgreSQL (Ubuntu/Debian)
sudo apt update
sudo apt install postgresql postgresql-contrib

# Create databases and user
sudo -u postgres psql
CREATE DATABASE exp2db;
CREATE DATABASE admindb;
CREATE USER ositech WITH PASSWORD 'Ositech430';
GRANT ALL PRIVILEGES ON DATABASE exp2db TO ositech;
GRANT ALL PRIVILEGES ON DATABASE admindb TO ositech;
ALTER USER ositech WITH SUPERUSER;

\c admindb
CREATE TABLE IF NOT EXISTS users ( userId TEXT PRIMARY KEY,  email TEXT NOT NULL, role TEXT NOT NULL, project TEXT NOT NULL );
CREATE TABLE IF NOT EXISTS projects ( dbname TEXT PRIMARY KEY, name TEXT NOT NULL, alias TEXT NOT NULL);

\c exp2db
CREATE TABLE IF NOT EXISTS Packages (pkgName TEXT PRIMARY KEY, version TEXT, licenses TEXT, cpe TEXT, flag INTEGER, comment TEXT);
CREATE TABLE IF NOT EXISTS Cves (cveId TEXT, pkgName TEXT, baseScore DOUBLE PRECISION, baseSeverity TEXT, attackVector TEXT, lastChanged TEXT, state TEXT, reason INTEGER, comment TEXT,  FOREIGN KEY (pkgName) REFERENCES Packages(pkgName));
  
\q

Then use restoreDB.py specifying the latest archive directory
```

### 5. Configure Environment

Create a `.env` file in the project root:

```env
# NVD API Configuration
NVD_API_KEY=your_nvd_api_key_here

# Database Configuration
DATABASE_URL=postgresql://username:password@localhost/admindb

# Optional: Redis for session management
REDIS_URL=redis://localhost:6379
```

### 6. Initialize Reflex

```bash
reflex init
```

## Usage

### Development Mode

Run the application in development mode with hot-reload:

```bash
reflex run
```

The application will be available at:
- Frontend: http://localhost:3000
- Backend API: http://localhost:8000

### Production Mode

Build and run in production:

```bash
reflex export --frontend-only
reflex run --env prod
```

## Configuration

### Project Setup

1. **Add Users**: Navigate to the Users page to add user accounts
2. **Create Projects**: Set up projects with database names and aliases
3. **Configure Packages**: Add packages to scan for vulnerabilities
4. **Set NVD API Key**: Ensure your `.env` file contains a valid NVD API key

### Database Schema

The system uses two types of databases:

- **Admin Database** (`admindb`): User accounts and project metadata
- **Project Databases**: Per-project CVE and package data

See [docs/DATABASE.md](docs/DATABASE.md) for complete schema documentation.

## Deployment

### Option 1: Docker Deployment

Create a `Dockerfile`:

```dockerfile
FROM python:3.11-slim

WORKDIR /app

# Install system dependencies
RUN apt-get update && apt-get install -y \
    postgresql-client \
    && rm -rf /var/lib/apt/lists/*

# Copy requirements and install
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy application
COPY . .

# Initialize Reflex
RUN reflex init

# Expose ports
EXPOSE 3000 8000

# Run application
CMD ["reflex", "run", "--env", "prod"]
```

Create `docker-compose.yml`:

```yaml
version: '3.8'

services:
  postgres:
    image: postgres:15
    environment:
      POSTGRES_USER: vms
      POSTGRES_PASSWORD: vms_password
      POSTGRES_DB: admindb
    volumes:
      - postgres_data:/var/lib/postgresql/data
    ports:
      - "5432:5432"

  redis:
    image: redis:7-alpine
    ports:
      - "6379:6379"

  vms:
    build: .
    ports:
      - "3000:3000"
      - "8000:8000"
    environment:
      DATABASE_URL: postgresql://vms:vms_password@postgres/admindb
      REDIS_URL: redis://redis:6379
      NVD_API_KEY: ${NVD_API_KEY}
    depends_on:
      - postgres
      - redis
    volumes:
      - ./projects:/app/projects

volumes:
  postgres_data:
```

Deploy with:

```bash
docker-compose up -d
```

### Option 2: Systemd Service (Linux)

Create `/etc/systemd/system/vms.service`:

```ini
[Unit]
Description=VMS - Vulnerability Management System
After=network.target postgresql.service

[Service]
Type=simple
User=vms
WorkingDirectory=/opt/vms
Environment="PATH=/opt/vms/venv/bin"
ExecStart=/opt/vms/venv/bin/reflex run --env prod
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
```

Enable and start:

```bash
sudo systemctl daemon-reload
sudo systemctl enable vms
sudo systemctl start vms
```

### Option 3: Reflex Hosting

Deploy to Reflex's managed hosting platform:

```bash
reflex deploy
```

Follow the prompts to configure your deployment. See [Reflex Deployment Docs](https://reflex.dev/docs/hosting/deploy-quick-start/) for details.

### Option 4: Nginx Reverse Proxy

For production deployments, use Nginx as a reverse proxy:

```nginx
server {
    listen 80;
    server_name vms.yourdomain.com;

    location / {
        proxy_pass http://localhost:3000;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
    }

    location /api {
        proxy_pass http://localhost:8000;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
    }

    # WebSocket support
    location /socket.io {
        proxy_pass http://localhost:8000;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
    }
}
```

## Project Structure

```
vms/
├── vms/                    # Main application package
│   ├── vms.py             # Main app (State + UI)
│   ├── db.py              # Database abstraction layer
│   ├── commands.py        # Async command execution
│   ├── scanner.py         # CVE scanner integration
│   ├── projConfig.py      # Project context management
│   ├── services/          # Business logic layer
│   │   ├── user_service.py
│   │   ├── cve_service.py
│   │   ├── package_service.py
│   │   └── report_service.py
│   └── cvescan/           # CVE scanning modules
│       └── lookup.py      # Linux component lookup
├── docs/                  # Documentation
│   ├── ARCHITECTURE.md
│   ├── DATABASE.md
│   ├── SERVICES.md
│   ├── COMMANDS.md
│   ├── UI_PATTERNS.md
│   ├── CONVENTIONS.md
│   └── EXAMPLES.md
├── projects/              # Per-project data
├── requirements.txt       # Python dependencies
├── rxconfig.py           # Reflex configuration
├── .env                  # Environment variables (not in git)
└── CLAUDE.md             # AI assistant documentation
```

## Documentation

Comprehensive documentation is available in the `docs/` directory:

- **[Architecture & Design Patterns](docs/ARCHITECTURE.md)** - System design and patterns
- **[Database Schemas & Abstraction](docs/DATABASE.md)** - Database layer and schemas
- **[Service Layer](docs/SERVICES.md)** - Business logic services
- **[Command Execution](docs/COMMANDS.md)** - Async task system
- **[UI Patterns](docs/UI_PATTERNS.md)** - Reflex UI development
- **[Coding Conventions](docs/CONVENTIONS.md)** - Code style and patterns
- **[Common Tasks & Examples](docs/EXAMPLES.md)** - How-to guides

## Development

### Running Tests

```bash
pytest tests/
```

### Code Style

The project follows Python best practices with:
- Service-oriented architecture
- Dependency injection
- Symbolic database operators
- Async/await patterns

See [docs/CONVENTIONS.md](docs/CONVENTIONS.md) for detailed guidelines.

### Database Migrations

Database schema changes are managed automatically by SQLAlchemy. For manual migrations:

```bash
alembic revision --autogenerate -m "Description"
alembic upgrade head
```

## API Integration

### NVD API Rate Limits

- With API Key: 50 requests per 30 seconds
- Without API Key: 5 requests per 30 seconds

The system automatically handles rate limiting and retries as well as API query pagination.

## Troubleshooting

### Common Issues

| Issue | Solution |
|-------|----------|
| Database connection failed | Check PostgreSQL is running and credentials in `.env` |
| NVD API rate limit | Ensure NVD_API_KEY is set in `.env` |
| Port already in use | Change ports in `rxconfig.py` |
| WebSocket connection failed | Check firewall and proxy settings |

See [docs/EXAMPLES.md#troubleshooting](docs/EXAMPLES.md#troubleshooting) for more details.

## Contributing

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/amazing-feature`)
3. Commit your changes (`git commit -m 'Add amazing feature'`)
4. Push to the branch (`git push origin feature/amazing-feature`)
5. Open a Pull Request

### Development Setup

```bash
# Install development dependencies
pip install -r requirements-dev.txt

# Run linters
flake8 vms/
black vms/

# Run tests with coverage
pytest --cov=vms tests/
```

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

## Acknowledgments

- [NIST NVD](https://nvd.nist.gov/) - Vulnerability database
- [Reflex](https://reflex.dev/) - Python web framework
- [SQLAlchemy](https://www.sqlalchemy.org/) - Database ORM

## Support

For questions, issues, or feature requests:

- **Issues**: [GitHub Issues](https://github.com/yourusername/vms/issues)
- **Discussions**: [GitHub Discussions](https://github.com/yourusername/vms/discussions)
- **Documentation**: [docs/](docs/)

## Project Status

**Active Development** - VMS is actively maintained and under continuous development.

**Last Updated**: December 2025

---

Built with ❤️ using [Reflex](https://reflex.dev/)
