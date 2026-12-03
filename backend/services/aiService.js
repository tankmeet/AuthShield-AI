const baseURL = (
    process.env.AI_ENGINE_URL ||
    "http://127.0.0.1:8000"
).replace(/\/+$/, "");

const ALGORITHM = "Isolation Forest";

const MEDIUM_RISK_THRESHOLD = 30;
const HIGH_RISK_THRESHOLD = 60;


// Secure fallback response
function getFallbackRisk() {

    return {
        riskScore: null,
        riskLevel: "UNASSESSED",
        isAnomaly: null,
        recommendation: "REVIEW_REQUIRED",
        algorithm: ALGORITHM
    };
}


// Validate AI prediction response
function validateRiskResponse(result) {

    if (
        !result ||
        typeof result !== "object" ||
        Array.isArray(result)
    ) {
        throw new Error("Invalid AI response format");
    }

    // Validate risk score
    if (
        typeof result.riskScore !== "number" ||
        !Number.isFinite(result.riskScore) ||
        result.riskScore < 0 ||
        result.riskScore > 100
    ) {
        throw new Error("Invalid AI risk score");
    }

    // Validate anomaly status
    if (typeof result.isAnomaly !== "boolean") {
        throw new Error("Invalid AI anomaly status");
    }

    // Validate anomaly score
    if (
        typeof result.anomalyScore !== "number" ||
        !Number.isFinite(result.anomalyScore)
    ) {
        throw new Error("Invalid AI anomaly score");
    }

    // Validate algorithm
    if (result.algorithm !== ALGORITHM) {
        throw new Error("Unexpected AI algorithm");
    }

    // Independently calculate expected classification
    let expectedRiskLevel;
    let expectedRecommendation;

    if (result.riskScore >= HIGH_RISK_THRESHOLD) {

        expectedRiskLevel = "HIGH";
        expectedRecommendation = "BLOCK";

    } else if (
        result.riskScore >= MEDIUM_RISK_THRESHOLD
    ) {

        expectedRiskLevel = "MEDIUM";
        expectedRecommendation = "REQUIRE_MFA";

    } else {

        expectedRiskLevel = "LOW";
        expectedRecommendation = "ALLOW";

    }

    // Reject inconsistent risk classification
    if (result.riskLevel !== expectedRiskLevel) {

        throw new Error(
            "Inconsistent AI risk classification"
        );

    }

    // Reject inconsistent recommendations
    if (
        result.recommendation !==
        expectedRecommendation
    ) {

        throw new Error(
            "Inconsistent AI recommendation"
        );

    }

    // Return only validated fields
    return {
        riskScore: result.riskScore,
        riskLevel: expectedRiskLevel,
        isAnomaly: result.isAnomaly,
        anomalyScore: result.anomalyScore,
        recommendation: expectedRecommendation,
        algorithm: ALGORITHM
    };
}


// AI risk assessment
async function assessRisk(features) {

    try {

        const response = await fetch(
            `${baseURL}/predict`,
            {
                method: "POST",

                headers: {
                    "Content-Type": "application/json",
                    "Accept": "application/json"
                },

                body: JSON.stringify(features),

                signal: AbortSignal.timeout(5000),

                redirect: "error"
            }
        );

        if (!response.ok) {

            throw new Error(
                `AI Engine HTTP ${response.status}`
            );

        }

        const result = await response.json();

        const validatedResult =
            validateRiskResponse(result);

        console.log(
            "AI Risk Assessment:",
            validatedResult
        );

        return validatedResult;

    } catch (error) {

        console.error(
            "AI Engine Error:",
            error.message
        );

        return getFallbackRisk();

    }
}


// Build standardized health response
function buildHealthResponse(
    status,
    online,
    healthy,
    modelLoaded,
    startTime
) {

    return {
        status,
        online,
        healthy,
        modelLoaded,
        algorithm: ALGORITHM,
        responseTimeMs: Date.now() - startTime,
        checkedAt: new Date().toISOString()
    };

}


// AI engine health monitoring
async function checkAIHealth() {

    const startTime = Date.now();

    try {

        const response = await fetch(
            `${baseURL}/health`,
            {
                method: "GET",

                headers: {
                    "Accept": "application/json"
                },

                signal: AbortSignal.timeout(3000),

                redirect: "error"
            }
        );

        if (!response.ok) {

            return buildHealthResponse(
                "DEGRADED",
                true,
                false,
                null,
                startTime
            );

        }

        const data = await response.json();

        if (
            !data ||
            typeof data !== "object" ||
            Array.isArray(data)
        ) {

            throw new Error(
                "Invalid AI health response"
            );

        }

        const healthy =
            data.status === "Healthy" &&
            data.modelLoaded === true &&
            data.mongodb === "Connected";

        return buildHealthResponse(
            healthy ? "ONLINE" : "DEGRADED",
            true,
            healthy,
            data.modelLoaded === true,
            startTime
        );

    } catch (error) {

        return buildHealthResponse(
            "UNAVAILABLE",
            false,
            false,
            null,
            startTime
        );

    }
}


module.exports = {
    assessRisk,
    checkAIHealth,
    validateRiskResponse
};