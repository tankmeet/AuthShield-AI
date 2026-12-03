# AuthShield AI — Deployment and Installation Guide

## 1. System Requirements

Recommended development environment:

- Windows 11 or compatible Linux distribution.
- 64-bit processor with virtualization support.
- 8 GB RAM minimum recommended.
- 16 GB RAM preferred.
- 20 GB available storage recommended.

## 2. Required Software

- Docker Desktop with Docker Compose.
- Visual Studio Code.
- Git.
- PowerShell.
- mkcert for local HTTPS certificates.
- 7-Zip for encrypted backups.

## 3. Environment Configuration

Configure the .env.docker file with the required non-secret environment variables.

Configure the secrets directory with the following files:

- session_secret.txt
- mfa_encryption_key.txt
- otp_hmac_secret.txt
- backend_mongo_uri.txt
- ai_mongo_uri.txt
- backend_redis_url.txt
- smtp_password.txt
- mongo_root_password.txt
- redis_password.txt

Generate deployment-specific credentials. Never publish secret files or environment credentials to GitHub.

Configure MongoDB users, Redis authentication and SMTP settings consistently with these secrets.

## 4. HTTPS Configuration

Generate a locally trusted certificate using mkcert and configure the Nginx certificate paths.

The local certificate is suitable for development and demonstration. Public deployment requires an appropriate publicly trusted certificate.

## 5. Build and Start

Run from the project root:

`docker compose --env-file .env.docker up -d --build`

## 6. Verify Deployment

`docker compose --env-file .env.docker ps`

Verify that all six services report healthy status.

Application URL:

https://localhost:9443

Health endpoint:

https://localhost:9443/api/health

## 7. Application Management

View logs:

`docker compose --env-file .env.docker logs --tail=100`

Restart services:

`docker compose --env-file .env.docker restart`

Stop services:

`docker compose --env-file .env.docker stop`

Remove containers while preserving named volumes:

`docker compose --env-file .env.docker down`

Do not use the volume deletion option unless permanent data removal is intended.

## 8. Backup

Execute the backup script:

`powershell -ExecutionPolicy Bypass -File .\scripts\backup.ps1`

Provide the required database credentials and archive encryption password when prompted.

Store encrypted backups and encryption credentials securely and separately.

## 9. Troubleshooting

- Unhealthy backend: Check MongoDB, Redis and secret configuration.
- Unavailable AI engine: Check model availability and AI container logs.
- Email verification failure: Check SMTP credentials and verification configuration.
- HTTPS certificate failure: Check certificate trust and Nginx configuration.
- Authentication failure: Check account verification, MFA status and security logs.

## 10. Deployment Status

The application has been deployed locally using Docker Compose. Public production deployment requires further security testing, operational configuration and infrastructure review.