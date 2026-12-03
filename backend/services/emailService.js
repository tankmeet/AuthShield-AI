const nodemailer = require("nodemailer");

const transporter = nodemailer.createTransport({

    host: process.env.SMTP_HOST,

    port: Number(process.env.SMTP_PORT || 465),

    secure: process.env.SMTP_SECURE === "true",

    requireTLS: process.env.SMTP_SECURE !== "true",

    auth: {
        user: process.env.SMTP_USER,
        pass: process.env.SMTP_PASS
    },

    connectionTimeout: 10000,
    greetingTimeout: 10000,
    socketTimeout: 15000

});


// Verify SMTP connection
async function verifyEmailConnection() {

    try {

        await transporter.verify();

        console.log("[EMAIL] SMTP connection successful");

        return true;

    } catch (error) {

        console.error(
            "[EMAIL] SMTP verification failed:",
            error.code || error.name
        );

        return false;

    }

}


// Send security notification
async function sendSecurityAlert({
    to,
    subject,
    text
}) {

    if (process.env.EMAIL_ALERTS_ENABLED !== "true") {
        return false;
    }

    try {

        await transporter.sendMail({

            from: {
                name: "AuthShield AI Security",
                address: process.env.SMTP_FROM
            },

            to,
            subject,
            text

        });

        console.log("[EMAIL] Security alert sent");

        return true;

    } catch (error) {

        console.error(
            "[EMAIL] Alert delivery failed:",
            error.code || error.name
        );

        return false;

    }

}


// Send identity verification OTP
async function sendVerificationCode({
    to,
    code
}) {

    if (
        process.env.EMAIL_VERIFICATION_ENABLED !== "true"
    ) {
        return false;
    }

    if (
        typeof to !== "string" ||
        !to ||
        typeof code !== "string" ||
        !/^\d{6}$/.test(code)
    ) {
        return false;
    }

    try {

        await transporter.sendMail({

            from: {
                name: "AuthShield AI Security",
                address: process.env.SMTP_FROM
            },

            to,

            subject: "AuthShield AI - Identity Verification",

            text: [
                "AuthShield AI Identity Verification",
                "",
                `Your verification code is: ${code}`,
                "",
                "This code expires in 5 minutes.",
                "",
                "Never share this code with anyone.",
                "",
                "If you did not request this code,",
                "ignore this email.",
                "",
                "AuthShield AI Security Team"
            ].join("\n")

        });

        console.log("[EMAIL] Verification email sent");

        return true;

    } catch (error) {

        console.error(
            "[EMAIL] Verification delivery failed:",
            error.code || error.name
        );

        return false;

    }

}


module.exports = {

    verifyEmailConnection,

    sendSecurityAlert,

    sendVerificationCode

};