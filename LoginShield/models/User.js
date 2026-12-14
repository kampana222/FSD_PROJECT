const mongoose = require("mongoose");

const userSchema = new mongoose.Schema({
    name: {
        type: String,
        required: true
    },

    email: {
        type: String,
        required: true,
        unique: true
    },

    password: {
        type: String,
        required: true
    },

    role: {
        type: String,
        enum: ["user", "admin"],
        default: "user"
    },

    failedAttempts: {
        type: Number,
        default: 0
    },

    isBlocked: {
        type: Boolean,
        default: false
    },

    otpHash: String,
    otpExpires: Date,

    pendingIP: String,
    pendingDevice: String,
    pendingRiskScore: Number
});

module.exports = mongoose.model("User", userSchema);