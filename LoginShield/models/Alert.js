const mongoose = require("mongoose");

const alertSchema = new mongoose.Schema({
    email: String,

    alertType: String,

    message: String,

    riskScore: Number,

    date: {
        type: Date,
        default: Date.now
    }
});

module.exports = mongoose.model("Alert", alertSchema);