
const { logSecurityEvent } = require("../services/securityLogger");
const crypto = require("crypto");
const argon2 = require("argon2");
const { z } = require("zod");

const {
    createRegistrationVerification,
    verifyRegistrationCode
} = require("../services/registrationVerificationService");
const User = require("../models/User");
const {
    createVerification,
    verifyCode
} = require("../services/verificationService");
const { redisClient } = require("../config/redis");

const {
    consumeRecoveryCode
} = require("../services/recoveryService");

const {
    sendLoginAlert
} = require("../services/alertService");

const {
    registerDevice
} = require("../services/deviceService");

const {
    evaluateLoginRisk
} = require("../services/loginEventService");

const {
    verifyMFA
} = require("../services/mfaService");

const logLoginEvent = require(
    "../services/loginEventService"
);


// ========================================
// REGISTRATION VALIDATION
// ========================================

const registerSchema = z.object({

    name: z.string().trim().min(2).max(100),

    email: z.string().trim().email().max(254),

    password: z.string().min(15).max(128)

}).strict();

const registrationOTPSchema = z.object({

    otp: z.string().regex(/^\d{6}$/)

}).strict();

// ========================================
// USER REGISTRATION
// ========================================

exports.register = async (req, res) => {

    try {

        res.set("Cache-Control", "no-store");

        if (
            req.get("Origin") !==
            (process.env.FRONTEND_URL ||
                "http://localhost:3000")
        ) {

            return res.status(403).json({
                message: "Invalid request origin"
            });

        }

        const result = registerSchema.safeParse(req.body);

        if (!result.success) {

            return res.status(400).json({
                message: "Invalid registration data"
            });

        }

        if (
            process.env.EMAIL_VERIFICATION_ENABLED
                !== "true"
        ) {

            return res.status(503).json({
                message: "Registration verification unavailable"
            });

        }

        const { name, email, password } = result.data;

        const normalizedEmail = email.toLowerCase();

        const hashedPassword = await argon2.hash(

            password,

            {
                type: argon2.argon2id,
                memoryCost: 65536,
                timeCost: 3,
                parallelism: 1
            }

        );

        const registrationId = crypto
            .createHash("sha256")
            .update(normalizedEmail)
            .digest("hex");

        await new Promise((resolve, reject) => {

            req.session.regenerate(error => {

                if (error) reject(error);
                else resolve();

            });

        });

        req.session.pendingRegistration = {

            registrationId,

            name,

            email: normalizedEmail,

            passwordHash: hashedPassword,

            expiresAt: Date.now() + 300000

        };

        const existingUser = await User.exists({
            email: normalizedEmail
        });

        // Never replace an existing account.
        if (!existingUser) {

            const verification =
                await createRegistrationVerification({

                    userId: registrationId,

                    email: normalizedEmail,

                    sessionId: req.sessionID

                });

            if (!verification.success) {

                delete req.session.pendingRegistration;

            }

        } else {

            delete req.session.pendingRegistration;

        }

        await new Promise((resolve, reject) => {

            req.session.save(error => {

                if (error) reject(error);
                else resolve();

            });

        });

        return res.status(202).json({

            message:
                "If registration is available, a verification code will be sent to your email.",

            verificationRequired: true,

            authenticated: false,

            expiresIn: 300

        });

    } catch (error) {

        console.error(
            "[REGISTRATION] Failed:",
            error.name
        );

        return res.status(500).json({
            message: "Registration request failed"
        });

    }

};

// ========================================
// VERIFY REGISTRATION EMAIL
// ========================================

exports.verifyRegistrationEmail = async (req, res) => {

    try {

        res.set("Cache-Control", "no-store");

        const pending =
            req.session?.pendingRegistration;

        if (
            req.session?.userId ||
            !pending ||
            !Number.isFinite(pending.expiresAt) ||
            pending.expiresAt <= Date.now()
        ) {

            return res.status(401).json({

                message:
                    "Registration session expired or invalid"

            });

        }

        const result =
            registrationOTPSchema.safeParse(req.body);

        if (!result.success) {

            return res.status(400).json({
                message: "Invalid verification code format"
            });

        }

        const verification =
            await verifyRegistrationCode({

                userId: pending.registrationId,

                sessionId: req.sessionID,

                otp: result.data.otp

            });

        if (!verification.success) {
            logSecurityEvent("EMAIL_VERIFICATION_FAILED", {
                requestId: req.requestId
            });

            return res.status(

                verification.reason ===
                    "TOO_MANY_ATTEMPTS"
                    ? 429
                    : 401

            ).json({

                message:
                    "Invalid or expired verification code"

            });

        }

        if (pending.expiresAt <= Date.now()) {

            return res.status(401).json({
                message: "Registration session expired"
            });

        }

        logSecurityEvent("EMAIL_VERIFICATION_SUCCESS", {
            requestId: req.requestId
        });

        // Create the account only after email verification.

        try {

            const createdUser = await User.create({

                name: pending.name,

                email: pending.email,

                password: pending.passwordHash,

                isVerified: true,

                role: "user"

            });
            logSecurityEvent("REGISTRATION_SUCCESS", {
                requestId: req.requestId,
                userId: createdUser._id
            });

        } catch (error) {

            if (error.code !== 11000) {
                throw error;
            }

            // Do not overwrite an existing account.

        }

        await new Promise((resolve, reject) => {

            req.session.destroy(error => {

                if (error) reject(error);
                else resolve();

            });

        });

        res.clearCookie("authshield.sid", {

            path: "/",

            httpOnly: true,

            sameSite: "lax",

            secure:
                process.env.NODE_ENV === "production"

        });

        return res.status(200).json({

            message:
                "Verification completed. Please sign in.",

            authenticated: false,

            loginRequired: true

        });

    } catch (error) {

        console.error(
            "[REGISTRATION] Verification failed:",
            error.name
        );

        return res.status(500).json({

            message:
                "Unable to complete registration"

        });

    }

};


// ========================================
// LOGIN VALIDATION
// ========================================

const loginSchema = z.object({

    email: z.string().trim().email().max(254),

    password: z.string().min(1).max(128),

    token: z.string()
        .regex(/^\d{6}$/)
        .optional(),

    recoveryCode: z.string()
        .regex(/^[A-Fa-f0-9]{4}(-[A-Fa-f0-9]{4}){3}$/)
        .optional()

}).strict().refine(
    (data) => !(data.token && data.recoveryCode),
    {
        message: "Provide either an OTP or a recovery code, not both."
    }
);

// ========================================
// EMAIL ENROLLMENT VALIDATION
// ========================================

const enrollmentVerificationSchema = z.object({

    otp: z.string().regex(/^\d{6}$/)

}).strict();

// Prevent account enumeration through timing
const dummyHash = argon2.hash(
    crypto.randomBytes(32).toString("hex"),
    {
        type: argon2.argon2id,
        memoryCost: 65536,
        timeCost: 3,
        parallelism: 1
    }
);


// ========================================
// USER LOGIN
// ========================================

exports.login = async (req, res) => {

    try {

        const result = loginSchema.safeParse(req.body);

        if (!result.success) {
            return res.status(400).json({
                message: "Invalid login data"
            });
        }

        const email = result.data.email.toLowerCase();

        const {
            password,
            token,
            recoveryCode
        } = result.data;

        const emailHash = crypto
            .createHash("sha256")
            .update(email)
            .digest("hex");

        const attemptKey = `login:failed:${emailHash}`;

        const attempts = Number(
            await redisClient.get(attemptKey) || 0
        );


        // ========================================
        // REDIS RATE LIMITING
        // ========================================

        if (attempts >= 5) {
            logSecurityEvent("ACCOUNT_RATE_LIMITED", {
                requestId: req.requestId,
                failedAttempts: attempts
            });

            await logLoginEvent({
                req,
                emailHash,
                status: "BLOCKED",
                failedAttempts: attempts
            });

            return res.status(429).json({
                message: "Too many login attempts. Try again later."
            });
        }


        // ========================================
        // USER AND PASSWORD VERIFICATION
        // ========================================

        const user = await User.findOne({ email })
            .select(
                "+password +mfaSecret +mfaLastUsedStep +recoveryCodes"
            );

        const validPassword = await argon2.verify(
            user ? user.password : await dummyHash,
            password
        );

        if (!user || !validPassword) {

            await redisClient.multi()
                .incr(attemptKey)
                .expire(attemptKey, 900)
                .exec();

            await logLoginEvent({
                req,
                userId: user ? user._id : null,
                emailHash,
                status: "FAILED",
                failedAttempts: attempts + 1
            });

            return res.status(401).json({
                message: "Invalid email or password"
            });
        }


        // ========================================
        // AI ADAPTIVE AUTHENTICATION
        // ========================================

        const assessment = await evaluateLoginRisk({
            req,
            userId: user._id,
            emailHash,
            failedAttempts: attempts
        });

        const risk = assessment.risk;

        if (
            assessment.travel?.impossibleTravel &&
            risk.riskLevel !== "HIGH"
        ) {
            void sendLoginAlert({
                user,
                type: "IMPOSSIBLE_TRAVEL",
                assessment
            });
        }

        console.log(
            `[AI] Risk Level: ${risk.riskLevel} | ` +
            `Risk Score: ${risk.riskScore}`
        );


        // Block high-risk authentication
        if (risk.riskLevel === "HIGH") {

            void sendLoginAlert({
                user,
                type: "HIGH_RISK",
                assessment
            });

            await logLoginEvent({
                req,
                userId: user._id,
                emailHash,
                status: "BLOCKED",
                failedAttempts: attempts,
                assessment
            });

            return res.status(403).json({
                message: "Login blocked due to suspicious activity.",
                authenticated: false
            });
        }


        // Deny login if AI is unavailable
        if (risk.riskLevel === "UNASSESSED") {

            await logLoginEvent({
                req,
                userId: user._id,
                emailHash,
                status: "BLOCKED",
                failedAttempts: attempts,
                assessment
            });

            return res.status(503).json({
                message: "Security verification temporarily unavailable.",
                authenticated: false
            });
        }


        // Require MFA for medium-risk login
       // Require identity verification for medium-risk users
// who have not enrolled in MFA.

if (
    risk.riskLevel === "MEDIUM" &&
    !user.mfaEnabled
) {

    res.set("Cache-Control", "no-store");

    await logLoginEvent({
        req,
        userId: user._id,
        emailHash,
        status: "BLOCKED",
        failedAttempts: attempts,
        assessment
    });

    // Only previously verified email addresses
    // qualify for this enrollment flow.
    if (!user.isVerified) {

        return res.status(403).json({
            message: "Verified account ownership required.",
            authenticated: false,
            identityVerificationRequired: true
        });

    }

    // Prevent session fixation
    await new Promise((resolve, reject) => {

        req.session.regenerate(error => {

            if (error) reject(error);
            else resolve();

        });

    });

    // Restricted session — no authenticated userId
    req.session.pendingEnrollment = {

        userId: user._id.toString(),

        stage: "EMAIL_VERIFICATION",

        expiresAt: Date.now() + 5 * 60 * 1000

    };

    const verification = await createVerification({

        userId: user._id.toString(),

        email: user.email,

        sessionId: req.sessionID

    });

    if (!verification.success) {

        await new Promise((resolve, reject) => {

            req.session.destroy(error => {

                if (error) reject(error);
                else resolve();

            });

        });

        return res.status(
            verification.reason === "EMAIL_DELIVERY_FAILED"
                ? 503
                : 429
        ).json({

            message: "Unable to start identity verification. Try again later.",

            authenticated: false

        });

    }

    await new Promise((resolve, reject) => {

        req.session.save(error => {

            if (error) reject(error);
            else resolve();

        });

    });

    return res.status(200).json({

        message: "Verification code sent to your email.",

        authenticated: false,

        enrollmentRequired: true,

        emailVerificationRequired: true,

        expiresIn: 300

    });

}   


        // ========================================
        // MFA AUTHENTICATION
        // ========================================

        let authenticationMethod = "PASSWORD";

        // Reject MFA credentials for non-MFA accounts
        if (
            !user.mfaEnabled &&
            (token || recoveryCode)
        ) {
            return res.status(400).json({
                message: "MFA is not enabled for this account"
            });
        }

        if (user.mfaEnabled) {

            if (!token && !recoveryCode) {

                return res.status(200).json({
                    message: "MFA verification required",
                    mfaRequired: true,
                    recoveryCodeAvailable:
                        user.recoveryCodes?.some(
                            code => !code.used
                        ) || false,
                    authenticated: false
                });
            }

            if (!user.mfaSecret) {

                return res.status(403).json({
                    message: "MFA configuration unavailable"
                });
            }


            // Common failed MFA handler
            const rejectMFA = async () => {

                await redisClient.multi()
                    .incr(attemptKey)
                    .expire(attemptKey, 900)
                    .exec();

                await logLoginEvent({
                    req,
                    userId: user._id,
                    emailHash,
                    status: "FAILED",
                    failedAttempts: attempts + 1,
                    assessment
                });

                logSecurityEvent("MFA_FAILED", {
                    requestId: req.requestId,
                    userId: user._id,
                    authenticationMethod: recoveryCode ? "RECOVERY_CODE" : "TOTP",
                    failedAttempts: attempts + 1
                });

                return res.status(401).json({
                    message: "Invalid or already used authentication code",
                    authenticated: false
                });
            };


            // ========================================
            // RECOVERY CODE AUTHENTICATION
            // ========================================

            if (recoveryCode) {

                const validRecoveryCode =
                    await consumeRecoveryCode(
                        user,
                        recoveryCode
                    );

                if (!validRecoveryCode) {
                    return await rejectMFA();
                }

                authenticationMethod = "RECOVERY_CODE";

                logSecurityEvent("RECOVERY_CODE_USED", {
                    requestId: req.requestId,
                    userId: user._id,
                    authenticationMethod: "RECOVERY_CODE"
                });

            } else {


                // ========================================
                // AUTHENTICATOR OTP VERIFICATION
                // ========================================

                const currentStep = Math.floor(
                    Date.now() / 30000
                );

                const validToken = await verifyMFA(
                    token,
                    user.mfaSecret
                );

                if (
                    !validToken ||
                    Math.floor(Date.now() / 30000) !== currentStep
                ) {
                    return await rejectMFA();
                }


                // Atomic OTP replay prevention
                const updated = await User.updateOne(
                    {
                        _id: user._id,
                        password: user.password,
                        mfaEnabled: true,
                        mfaSecret: user.mfaSecret,

                        $or: [
                            { mfaLastUsedStep: null },
                            {
                                mfaLastUsedStep: {
                                    $lt: currentStep
                                }
                            }
                        ]
                    },
                    {
                        $set: {
                            mfaLastUsedStep: currentStep
                        }
                    }
                );

                if (updated.modifiedCount !== 1) {
                    return await rejectMFA();
                }

                authenticationMethod = "TOTP";
                logSecurityEvent("MFA_SUCCESS", {
                    requestId: req.requestId,
                    userId: user._id,
                    authenticationMethod: "TOTP"
                });
            }
        }


        // ========================================
        // SECURE SESSION CREATION
        // ========================================

        await new Promise((resolve, reject) => {

            req.session.regenerate(error => {

                if (error) reject(error);
                else resolve();

            });
        });

        req.session.userId = user._id.toString();

        await User.updateOne(
            { _id: user._id },
            {
                $set: {
                    lastLogin: new Date()
                }
            }
        );

        await new Promise((resolve, reject) => {

            req.session.save(error => {

                if (error) reject(error);
                else resolve();

            });
        });

        await redisClient.del(attemptKey);


        // ========================================
        // TRUSTED DEVICE MANAGEMENT
        // ========================================

        // Only TOTP-authenticated logins automatically
        // register a trusted device.

        if (authenticationMethod === "TOTP") {

            try {

                await registerDevice(
                    req,
                    res,
                    user._id
                );

                if (
                    assessment.features.isNewDevice === 1
                ) {

                    logSecurityEvent("NEW_DEVICE", {
                        requestId: req.requestId,
                        userId: user._id,
                        authenticationMethod: "TOTP",
                        riskLevel: assessment.risk.riskLevel,
                        riskScore: assessment.risk.riskScore
                    });
                    void sendLoginAlert({
                        user,
                        type: "NEW_DEVICE",
                        assessment
                    });
                }

                console.log(
                    "[DEVICE] Trusted device processed"
                );

            } catch (error) {

                console.error(
                    "[DEVICE] Registration failed:",
                    error.name
                );
            }
        }


        // ========================================
        // SUCCESSFUL SECURITY EVENT
        // ========================================

        await logLoginEvent({
            req,
            userId: user._id,
            emailHash,
            status: "SUCCESS",
            failedAttempts: attempts,
            assessment,
            authenticationMethod
        });

        console.log(
            `[AUTH] Authentication method: ${authenticationMethod}`
        );


        // ========================================
        // LOGIN RESPONSE
        // ========================================

        return res.status(200).json({

            message: "Login successful",

            authenticated: true,

            mfaRequired: false,

            authenticationMethod,

            user: {
                id: user._id,
                name: user.name,
                email: user.email,
                role: user.role
            }
        });

    } catch (error) {

        console.error(
            "Login error:",
          error.name
        );

         return res.status(500).json({
            message: "Internal server error"
        });
    }
};

// Verify email ownership for restricted MFA enrollment

exports.verifyEnrollmentEmail = async (req, res) => {

    try {

        res.set("Cache-Control", "no-store");

        const pending = req.session?.pendingEnrollment;

        if (
            req.session?.userId ||
            !pending ||
            pending.stage !== "EMAIL_VERIFICATION" ||
            !Number.isFinite(pending.expiresAt) ||
            pending.expiresAt <= Date.now()
        ) {

            return res.status(401).json({
                message: "Enrollment session expired or invalid"
            });

        }

        const result =
            enrollmentVerificationSchema.safeParse(req.body);

        if (!result.success) {

            return res.status(400).json({
                message: "Invalid verification code format"
            });

        }

        const user = await User.findById(pending.userId);

        if (
            !user ||
            !user.isVerified ||
            user.mfaEnabled
        ) {

            return res.status(403).json({
                message: "Enrollment unavailable"
            });

        }

        const verification = await verifyCode({

            userId: pending.userId,

            sessionId: req.sessionID,

            otp: result.data.otp

        });

        if (!verification.success) {
            logSecurityEvent("EMAIL_VERIFICATION_FAILED", {
                requestId: req.requestId,
                userId: user._id
            });

            return res.status(
                verification.reason === "TOO_MANY_ATTEMPTS"
                    ? 429
                    : 401
            ).json({

                message: "Invalid or expired verification code"

            });

        }

        logSecurityEvent("EMAIL_VERIFICATION_SUCCESS", {
            requestId: req.requestId,
            userId: user._id
        });

        // Rotate session after identity verification
        await new Promise((resolve, reject) => {

            req.session.regenerate(error => {

                if (error) reject(error);
                else resolve();

            });

        });

        req.session.pendingEnrollment = {

            userId: user._id.toString(),

            stage: "MFA_ENROLLMENT",

            expiresAt: Date.now() + 10 * 60 * 1000

        };

        await new Promise((resolve, reject) => {

            req.session.save(error => {

                if (error) reject(error);
                else resolve();

            });

        });

        return res.status(200).json({

            message: "Email verification successful",

            authenticated: false,

            mfaEnrollmentRequired: true,

            expiresIn: 600

        });

    } catch (error) {

        console.error(
            "[ENROLLMENT] Verification failed:",
            error.name
        );

        return res.status(500).json({
            message: "Identity verification failed"
        });

    }

};

