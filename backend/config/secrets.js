
const fs = require("node:fs");

function loadSecret(name, options = {}) {

    const {
        required = true,
        pattern = null,
        minLength = 1
    } = options;

    const filePath = process.env[`${name}_FILE`];

    let value;

    if (filePath) {

        try {

            value = fs.readFileSync(filePath, "utf8")
                .replace(/^\uFEFF/, "")
                .replace(/\r?\n$/, "");

        } catch {

            throw new Error(
                `Unable to read secret file for ${name}`
            );

        }

    } else {

        value = process.env[name];

    }

    if (!value) {

        if (required) {
            throw new Error(
                `Required secret ${name} is missing`
            );
        }

        return undefined;

    }

    if (value.length < minLength) {

        throw new Error(
            `Invalid secret length for ${name}`
        );

    }

    if (pattern && !pattern.test(value)) {

        throw new Error(
            `Invalid secret format for ${name}`
        );

    }

    return value;

}


function initializeSecrets() {

    const emailEnabled =
        process.env.EMAIL_ALERTS_ENABLED === "true" ||
        process.env.EMAIL_VERIFICATION_ENABLED === "true";

    const secrets = [

        {
            name: "SESSION_SECRET",
            options: {
                minLength: 32
            }
        },

        {
            name: "MFA_ENCRYPTION_KEY",
            options: {
                pattern: /^[a-fA-F0-9]{64}$/
            }
        },

        {
            name: "OTP_HMAC_SECRET",
            options: {
                pattern: /^[a-fA-F0-9]{64}$/
            }
        },

        {
            name: "MONGO_URI",
            options: {
                pattern: /^mongodb(?:\+srv)?:\/\/\S+$/
            }
        },

        {
            name: "REDIS_URL",
            options: {
                pattern: /^rediss?:\/\/\S+$/
            }
        },

        {
            name: "SMTP_PASS",
            options: {
                required: emailEnabled
            }
        }

    ];

    for (const secret of secrets) {

        const value = loadSecret(
            secret.name,
            secret.options
        );

        if (value !== undefined) {

            process.env[secret.name] = value;

        }

    }

    console.log(
        "[SECRETS] Application secrets initialized"
    );

}


module.exports = {
    loadSecret,
    initializeSecrets
};
