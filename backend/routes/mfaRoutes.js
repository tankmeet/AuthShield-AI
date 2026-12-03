const express = require("express");

const { rateLimit } = require("express-rate-limit");

const mfaController =
    require("../controllers/mfaController");

const requireEnrollment =
    require("../middleware/requireEnrollment");

const router = express.Router();


// ========================================
// RATE LIMITING
// ========================================

const recoveryLimiter = rateLimit({

    windowMs: 15 * 60 * 1000,

    limit: 5,

    standardHeaders: true,

    legacyHeaders: false,

    message: {
        message: "Too many recovery code requests"
    }

});


const enrollmentLimiter = rateLimit({

    windowMs: 15 * 60 * 1000,

    limit: 15,

    standardHeaders: true,

    legacyHeaders: false,

    message: {
        message: "Too many enrollment requests"
    }

});


// ========================================
// ORIGIN VERIFICATION
// ========================================

function verifyOrigin(req, res, next) {

    const allowedOrigin =
        process.env.FRONTEND_URL ||
        "http://localhost:3000";

    if (req.get("Origin") !== allowedOrigin) {

        return res.status(403).json({
            message: "Invalid request origin"
        });

    }

    next();

}


// ========================================
// FULL AUTHENTICATION MIDDLEWARE
// ========================================

function requireAuth(req, res, next) {

    if (!req.session?.userId) {

        return res.status(401).json({
            message: "Unauthorized"
        });

    }

    next();

}


// ========================================
// RESTRICTED MFA ENROLLMENT ROUTES
// ========================================

router.post(

    "/enrollment/setup",

    verifyOrigin,

    enrollmentLimiter,

    requireEnrollment,

    mfaController.setupEnrollmentMFA

);


router.post(

    "/enrollment/enable",

    verifyOrigin,

    enrollmentLimiter,

    requireEnrollment,

    mfaController.enableEnrollmentMFA

);


// ========================================
// FULLY AUTHENTICATED ROUTES
// ========================================

router.use(requireAuth);


router.post(

    "/setup",

    verifyOrigin,

    mfaController.setupMFA

);


router.post(

    "/enable",

    verifyOrigin,

    mfaController.enableMFA

);


router.get(

    "/status",

    mfaController.getMFAStatus

);


router.post(

    "/recovery/generate",

    verifyOrigin,

    recoveryLimiter,

    mfaController.generateRecoveryCodes

);


module.exports = router;