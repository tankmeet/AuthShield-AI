
function requireEnrollment(req, res, next) {

    res.set("Cache-Control", "no-store");

    const pending = req.session?.pendingEnrollment;

    const validUserId =
        typeof pending?.userId === "string" &&
        /^[a-fA-F0-9]{24}$/.test(pending.userId);

    const validExpiry =
        Number.isFinite(pending?.expiresAt);

    const expired =
        !validExpiry ||
        pending.expiresAt <= Date.now();

    // Validate restricted MFA enrollment session
    if (
        req.session?.userId ||
        !pending ||
        !validUserId ||
        pending.stage !== "MFA_ENROLLMENT" ||
        expired
    ) {

        return res.status(401).json({
            message:
                "Valid MFA enrollment session required"
        });

    }

    req.enrollmentUserId = pending.userId;

    next();

}

module.exports = requireEnrollment;
