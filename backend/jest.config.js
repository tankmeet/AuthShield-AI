
module.exports = {

    testEnvironment: "node",

    testMatch: [
        "**/tests/**/*.test.js"
    ],

    setupFiles: [
        "<rootDir>/tests/setup.js"
    ],

    // Disable unnecessary Babel transformation
    transform: {},

    // Use real Node.js timers
    fakeTimers: {
        enableGlobally: false
    },

    resetModules: false,

    testTimeout: 30000,

    clearMocks: true,

    restoreMocks: true,

    verbose: true,

    collectCoverageFrom: [
        "controllers/**/*.js",
        "services/**/*.js",
        "middleware/**/*.js",
        "routes/**/*.js"
    ],

    coverageDirectory: "coverage"

};
