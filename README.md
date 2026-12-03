# AuthShield AI

## AI-Powered Adaptive Authentication and Security System

### 1. Project Overview

AuthShield AI is an intelligent authentication system designed to enhance traditional password-based authentication using machine learning, multi-factor authentication, behavioral analysis and real-time security monitoring.

The system evaluates login attempts dynamically and determines the appropriate authentication requirements based on calculated risk levels.

### 2. Project Objectives

- Prevent unauthorized account access.
- Detect anomalous login behavior.
- Implement risk-based adaptive authentication.
- Protect user credentials and sessions.
- Detect suspicious devices and impossible travel.
- Provide real-time security monitoring.
- Implement secure containerized deployment.

### 3. Key Features

- Secure user registration and email OTP verification.
- Argon2id password hashing.
- AI-powered login risk assessment.
- TOTP-based multi-factor authentication.
- Single-use recovery codes.
- Trusted device management.
- IP geolocation and impossible travel detection.
- Login rate limiting and brute-force protection.
- Redis-based session management.
- Security activity dashboard.
- AI engine health monitoring.
- Structured security logging.
- HTTPS and reverse proxy protection.
- Docker secrets management.
- Encrypted database backups and restoration.

### 4. Technology Stack

| Component | Technology |
|---|---|
| Frontend | Next.js, React, TypeScript |
| Backend | Node.js, Express.js |
| AI Engine | Python, FastAPI |
| Machine Learning | Isolation Forest |
| Database | MongoDB |
| Cache and Sessions | Redis |
| Password Hashing | Argon2id |
| MFA | TOTP |
| Reverse Proxy | Nginx |
| Containerization | Docker Compose |
| Logging | Winston |
| Backup Encryption | 7-Zip AES-256 |

### 5. AI Risk Assessment

The machine learning engine evaluates the following login characteristics:

- Failed login attempts.
- Login hour.
- New device detection.
- New IP address detection.
- Request frequency.
- Unusual geographical location.

| Risk Level | Risk Score | Authentication Decision |
|---|---|---|
| LOW | Below 30 | Allow, subject to existing MFA requirements |
| MEDIUM | 30 to below 60 | Require MFA or restricted enrollment |
| HIGH | 60–100 | Block authentication |
| UNASSESSED | Unavailable | Reject authentication temporarily |

### 6. Security Controls

The application implements password hashing, input validation, Origin verification, secure session cookies, OTP replay prevention, recovery code reuse prevention, database access restrictions and encrypted MFA secret storage.

### 7. Deployment

The application is deployed using six Docker services:

- Frontend
- Backend
- AI Engine
- MongoDB
- Redis
- Nginx

The local application is accessible at:

https://localhost:9443

### 8. Security Testing

Security assessment activities include dependency vulnerability scanning, static application security testing, dynamic application security testing, API security testing and automated regression testing.

Final regression testing and security assessment verification remain pending.

### 9. Backup and Disaster Recovery

MongoDB and Redis backups are protected using encrypted archives and SHA-256 integrity verification. Isolated restoration tests have been performed successfully, including restoration of MongoDB records and loading an empty Redis snapshot.

### 10. Future Enhancements

- WebAuthn and passkey authentication.
- Advanced behavioral biometrics.
- Continuous authentication.
- SIEM integration.
- Automated incident response.
- Cloud deployment.
- Continuous security testing through CI/CD.

### 11. Project Status

Functional prototype implemented and deployed locally. Final security validation is pending.

### 12. Disclaimer

This project is developed for educational, research and authorized cybersecurity purposes. Production deployment requires additional security validation, infrastructure configuration and operational review.