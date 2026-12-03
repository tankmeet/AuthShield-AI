
const { createClient } = require("redis");

const redisClient = createClient({
    url: process.env.REDIS_URL,
    socket: {
        connectTimeout: 5000,
        reconnectStrategy: false
    }
});

redisClient.on("error", (err) => {
    console.error("[REDIS] Connection error");
});

async function connectRedis() {
    await redisClient.connect();
    console.log("Redis connected successfully");
}

module.exports = { redisClient, connectRedis };
    