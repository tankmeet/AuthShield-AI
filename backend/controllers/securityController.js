
const LoginEvent = require("../models/LoginEvent");
const { checkAIHealth } = require("../services/aiService");


// Security activity and risk statistics
async function getLoginEvents(req, res) {

    try {

        const userId = req.session?.userId;

        if (!userId) {
            return res.status(401).json({
                message: "Unauthorized"
            });
        }

        const [
            events,
            total,
            successful,
            failed,
            blocked,
            lowRisk,
            mediumRisk,
            highRisk,
            unassessed,
            impossibleTravel
        ] = await Promise.all([

            LoginEvent.find({ userId })
                .select(
                    "ipAddress userAgent status failedAttempts " +
                    "riskScore riskLevel isAnomaly createdAt " +
                    "location distanceKm travelSpeedKmh " +
                    "impossibleTravel recommendation algorithm"
                )
                .sort({ createdAt: -1 })
                .limit(50)
                .lean(),

            LoginEvent.countDocuments({ userId }),

            LoginEvent.countDocuments({
                userId,
                status: "SUCCESS"
            }),

            LoginEvent.countDocuments({
                userId,
                status: "FAILED"
            }),

            LoginEvent.countDocuments({
                userId,
                status: "BLOCKED"
            }),

            LoginEvent.countDocuments({
                userId,
                riskLevel: "LOW"
            }),

            LoginEvent.countDocuments({
                userId,
                riskLevel: "MEDIUM"
            }),

            LoginEvent.countDocuments({
                userId,
                riskLevel: "HIGH"
            }),

            LoginEvent.countDocuments({
                userId,
                riskLevel: {
                    $nin: ["LOW", "MEDIUM", "HIGH"]
                }
            }),

            LoginEvent.countDocuments({
                userId,
                impossibleTravel: true
            })

        ]);

        res.set("Cache-Control", "no-store");

        return res.status(200).json({

            statistics: {
                total,
                successful,
                failed,
                blocked,
                impossibleTravel
            },

            riskDistribution: {
                low: lowRisk,
                medium: mediumRisk,
                high: highRisk,
                unassessed
            },

            events

        });

    } catch (error) {

        console.error(
            "Security activity error:",
            error.name
        );

        return res.status(500).json({
            message: "Unable to retrieve security activity"
        });

    }
}


// Live AI engine health monitoring
async function getAIHealth(req, res) {

    try {

        const userId = req.session?.userId;

        if (!userId) {
            return res.status(401).json({
                message: "Unauthorized"
            });
        }

        const health = await checkAIHealth();

        res.set("Cache-Control", "no-store");

        return res.status(200).json(health);

    } catch (error) {

        console.error(
            "AI Health Check Error:",
            error.name
        );

        return res.status(500).json({
            message: "Unable to check AI engine health"
        });

    }
}


// Export security controllers
module.exports = {
    getLoginEvents,
    getAIHealth
};
