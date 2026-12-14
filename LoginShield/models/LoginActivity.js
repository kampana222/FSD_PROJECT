const mongoose = require("mongoose");

const activitySchema = new mongoose.Schema({
    email: String,
    ipAddress: String,
    device: String,
    status: String,

    riskScore: {
        type: Number,
        default: 0
    },

    suspicious: {
        type: Boolean,
        default: false
    },

    date: {
        type: Date,
        default: Date.now
    }
});

module.exports = mongoose.model("LoginActivity", activitySchema);