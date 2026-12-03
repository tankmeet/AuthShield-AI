
const crypto = require("node:crypto");
const logger = require("../config/logger");

function requestLogger(req, res, next) {

    const requestId = crypto.randomUUID();

    const startTime = process.hrtime.bigint();

    req.requestId = requestId;

    res.setHeader("X-Request-ID", requestId);

    res.on("finish", () => {

        const endTime = process.hrtime.bigint();

        const durationMs =
            Number(endTime - startTime) / 1000000;

        const statusCode = res.statusCode;

        const logData = {

            event: "HTTP_REQUEST",

            requestId,

            method: req.method,

            route: req.route?.path
                ? `${req.baseUrl}${req.route.path}`
                : "UNMATCHED",

            statusCode,

            responseTimeMs: Number(
                durationMs.toFixed(2)
            )

        };

        if (statusCode >= 500) {

            logger.error("HTTP request failed", logData);

        } else if (statusCode >= 400) {

            logger.warn("HTTP request rejected", logData);

        } else {

            logger.info("HTTP request completed", logData);

        }

    });

    next();

}

module.exports = requestLogger;
