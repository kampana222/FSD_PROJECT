const express = require("express");

const User = require("../models/User");
const LoginActivity = require("../models/LoginActivity");
const Alert = require("../models/Alert");

const adminAuth = require("./adminAuth");

const router = express.Router();

router.use(adminAuth);


// VIEW ALL USERS
router.get("/users", async (req, res) => {
    try {
        const users = await User.find().select("-password -otpHash");

        res.json({
            totalUsers: users.length,
            users
        });

    } catch (error) {
        res.status(500).json({
            message: "Unable to fetch users"
        });
    }
});


// VIEW ALL LOGIN ACTIVITIES
router.get("/activities", async (req, res) => {
    try {
        const activities = await LoginActivity.find().sort({ date: -1 });

        res.json({
            totalActivities: activities.length,
            activities
        });

    } catch (error) {
        res.status(500).json({
            message: "Unable to fetch activities"
        });
    }
});


// VIEW ALL SECURITY ALERTS
router.get("/alerts", async (req, res) => {
    try {
        const alerts = await Alert.find().sort({ date: -1 });

        res.json({
            totalAlerts: alerts.length,
            alerts
        });

    } catch (error) {
        res.status(500).json({
            message: "Unable to fetch alerts"
        });
    }
});


// DASHBOARD STATISTICS
router.get("/dashboard", async (req, res) => {
    try {

        const totalUsers = await User.countDocuments();

        const blockedUsers = await User.countDocuments({
            isBlocked: true
        });

        const totalLoginAttempts = await LoginActivity.countDocuments();

        const successfulLogins = await LoginActivity.countDocuments({
            status: "Success"
        });

        const failedLogins = await LoginActivity.countDocuments({
            status: "Failed"
        });

        const suspiciousLogins = await LoginActivity.countDocuments({
            suspicious: true
        });

        const totalAlerts = await Alert.countDocuments();

        res.json({
            totalUsers,
            blockedUsers,
            totalLoginAttempts,
            successfulLogins,
            failedLogins,
            suspiciousLogins,
            totalAlerts
        });

    } catch (error) {

        res.status(500).json({
            message: "Unable to fetch dashboard statistics"
        });

    }
});


module.exports = router;