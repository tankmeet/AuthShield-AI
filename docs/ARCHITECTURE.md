# AuthShield AI — System Architecture

## 1. Architectural Overview

AuthShield AI implements a modular, containerized architecture that separates presentation, application logic, machine learning, persistent storage, session management and reverse proxy services.

## 2. System Components

| Component | Technology | Internal Port |
|---|---|---|
| Frontend | Next.js and React | 3000 |
| Backend | Node.js and Express | 5000 |
| AI Engine | Python and FastAPI | 8000 |
| Database | MongoDB | 27017 |
| Session Store | Redis | 6379 |
| Reverse Proxy | Nginx | 80 and 443 |

## 3. Network Architecture

The application uses separate Docker networks to reduce unnecessary service exposure.

The proxy network connects Nginx, the frontend and the backend.

The application network connects the backend, MongoDB, Redis and the AI engine.

The backend participates in both networks. Database and AI services are not directly published to the host.

The application is accessible locally through https://localhost:9443.

## 4. Registration Workflow

1. User submits name, email and password.
2. Backend validates the registration request.
3. Password is hashed using Argon2id.
4. Email verification OTP is generated.
5. Pending registration information is maintained temporarily.
6. User submits the verification OTP.
7. Backend validates the OTP.
8. Verified user account is created in MongoDB.

## 5. Authentication Workflow

1. User submits login credentials.
2. Backend validates request Origin and input.
3. Rate limiting is evaluated.
4. Password hash is verified.
5. Behavioral features are collected.
6. AI engine calculates the login risk score.
7. Backend applies the authentication policy.
8. Required MFA or recovery code verification is performed.
9. A secure Redis-backed session is established after successful authentication.
10. Login activity is recorded in MongoDB.

## 6. AI Engine Architecture

The AI engine uses an Isolation Forest anomaly detection model.

Input features:

- failedAttempts
- loginHour
- isNewDevice
- isNewIP
- requestsPerMinute
- isUnusualLocation

The AI engine returns a risk score, risk classification, anomaly indicator and authentication recommendation.

Risk classification:

- LOW: Below 30.
- MEDIUM: 30 to below 60.
- HIGH: 60 to 100.
- UNASSESSED: Risk assessment unavailable.

The backend validates the AI response before applying authentication decisions.

## 7. Database Architecture

### Users Collection

Stores user identity, password hashes, account verification status, MFA configuration and hashed recovery codes.

### LoginEvents Collection

Stores authentication events, login status, risk scores, IP addresses, device context and impossible travel indicators.

### TrustedDevices Collection

Stores hashed device identifiers, associated user IDs, trust status, expiration timestamps and revocation information.

### Redis

Stores application sessions, failed login counters, request frequency counters, temporary verification data and security alert cooldowns.

## 8. Security Architecture

The application incorporates:

- Argon2id password hashing.
- AES-256-GCM encryption of MFA secrets.
- TOTP replay prevention.
- Single-use hashed recovery codes.
- Origin validation.
- Input schema validation.
- Rate limiting.
- Secure and HttpOnly session cookies in HTTPS deployment.
- HTTPS encryption.
- Network segmentation.
- Database least privilege.
- File-based Docker secrets.
- Structured security logging.

## 9. Monitoring Architecture

The security dashboard displays authentication activity, risk distribution, impossible travel alerts and AI engine health.

Winston provides structured application and security event logging.

## 10. Disaster Recovery

MongoDB and Redis backups are maintained in encrypted archives with SHA-256 integrity verification.

Isolated restoration procedures are used to validate backup readability and database recovery without overwriting the active application database.

## 11. Architectural Limitations

- The application is currently a locally deployed functional prototype.
- IP-based geolocation may be inaccurate.
- The machine learning model requires additional real-world evaluation.
- The local HTTPS certificate is not intended for public production deployment.
- High availability and distributed failover are not implemented.
- Final regression testing and security assessment verification remain pending.