require("dotenv").config();

const app = require("./app");

const connectDB = require("./config/db");

const { connectRedis } = require("./config/redis");

const PORT = process.env.PORT || 5000;

const HOST = process.env.HOST || "127.0.0.1";


async function startServer() {

    try {

        // Connect MongoDB
        await connectDB();

        // Initialize user indexes
        await require("./models/User").init();

        // Connect Redis
        await connectRedis();

        // Start HTTP server
        app.listen(PORT, HOST, () => {

            console.log(
                `AuthShield AI running on http://${HOST}:${PORT}`
            );

            console.log(
                `Environment: ${process.env.NODE_ENV || "development"}`
            );

        });

    } catch (error) {

        console.error(
            "Startup failed:",
            error.message
        );

        process.exit(1);

    }

}


if (require.main === module) {

    startServer();

}