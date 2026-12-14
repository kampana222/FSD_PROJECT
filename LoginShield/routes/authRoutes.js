const express = require("express");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const crypto = require("crypto");

const User = require("../models/User");
const LoginActivity = require("../models/LoginActivity");
const Alert = require("../models/Alert");

const router = express.Router();


// AUTHENTICATION MIDDLEWARE
const authMiddleware = async (req, res, next) => {
    try {
        const token = req.headers.authorization?.split(" ")[1];

        if (!token) {
            return res.status(401).json({
                message: "Please login first"
            });
        }

        const decoded = jwt.verify(token, process.env.JWT_SECRET);
        const user = await User.findById(decoded.id);

        if (!user) {
            return res.status(404).json({
                message: "User not found"
            });
        }

        req.user = user;
        next();

    } catch (error) {
        res.status(401).json({
            message: "Invalid token"
        });
    }
};


// USER REGISTRATION
router.post("/register", async (req, res) => {
    try {
        const { name, email, password } = req.body;

        const existingUser = await User.findOne({ email });

        if (existingUser) {
            return res.status(400).json({
                message: "User already exists"
            });
        }

        const hashedPassword = await bcrypt.hash(password, 10);

        const user = new User({
            name,
            email,
            password: hashedPassword
        });

        await user.save();

        res.status(201).json({
            message: "Registration successful"
        });

    } catch (error) {
        res.status(500).json({
            message: "Registration failed"
        });
    }
});


// USER LOGIN
router.post("/login", async (req, res) => {
    try {
        const { email, password } = req.body;

        const user = await User.findOne({ email });

        if (!user) {
            return res.status(404).json({
                message: "User not found"
            });
        }

        if (user.isBlocked) {
            return res.status(403).json({
                message: "Account is blocked"
            });
        }

        const isMatch = await bcrypt.compare(password, user.password);

        const ipAddress = req.ip;

        const device =
            req.headers["x-device-id"] ||
            req.headers["user-agent"] ||
            "Unknown";

        if (!isMatch) {

            user.failedAttempts += 1;

            await LoginActivity.create({
                email,
                ipAddress,
                device,
                status: "Failed",
                riskScore: 20,
                suspicious: false
            });

            if (user.failedAttempts >= 3) {
                await Alert.create({
                    email,
                    alertType: "Multiple Failed Attempts",
                    message: "Repeated incorrect password attempts detected",
                    riskScore: 60
                });
            }

            if (user.failedAttempts >= 5) {
                user.isBlocked = true;
            }

            await user.save();

            return res.status(401).json({
                message: "Incorrect password",
                failedAttempts: user.failedAttempts,
                isBlocked: user.isBlocked
            });
        }

        const previousLogin = await LoginActivity.findOne({
            email,
            status: "Success"
        }).sort({ date: -1 });

        let riskScore = 0;

        if (previousLogin) {

            if (previousLogin.ipAddress !== ipAddress) {
                riskScore += 40;
            }

            if (previousLogin.device !== device) {
                riskScore += 30;
            }
        }

        user.failedAttempts = 0;

        // SUSPICIOUS LOGIN DETECTION
        if (riskScore >= 30) {

            const otp = crypto.randomInt(100000, 1000000).toString();

            user.otpHash = await bcrypt.hash(otp, 10);
            user.otpExpires = new Date(Date.now() + 5 * 60 * 1000);

            user.pendingIP = ipAddress;
            user.pendingDevice = device;
            user.pendingRiskScore = riskScore;

            await user.save();

            await LoginActivity.create({
                email,
                ipAddress,
                device,
                status: "Pending OTP",
                riskScore,
                suspicious: true
            });

            await Alert.create({
                email,
                alertType: "Suspicious Login",
                message: "Login attempt from a new device or IP address",
                riskScore
            });

            return res.json({
                message: "Suspicious login detected",
                riskScore,
                requiresOTP: true,
                demoOTP: otp
            });
        }

        await user.save();

        const token = jwt.sign(
            { id: user._id },
            process.env.JWT_SECRET,
            { expiresIn: "1h" }
        );

        await LoginActivity.create({
            email,
            ipAddress,
            device,
            status: "Success",
            riskScore,
            suspicious: false
        });

        res.json({
            message: "Login successful",
            riskScore,
            token
        });

    } catch (error) {
        console.log(error);

        res.status(500).json({
            message: "Login failed"
        });
    }
});


// OTP VERIFICATION
router.post("/verify-otp", async (req, res) => {
    try {
        const { email, otp } = req.body;

        const user = await User.findOne({ email });

        if (!user || !user.otpHash) {
            return res.status(400).json({
                message: "No OTP verification pending"
            });
        }

        if (!user.otpExpires || user.otpExpires < new Date()) {
            return res.status(400).json({
                message: "OTP expired"
            });
        }

        const isValid = await bcrypt.compare(otp, user.otpHash);

        if (!isValid) {

            await Alert.create({
                email,
                alertType: "Invalid OTP",
                message: "Incorrect OTP entered during login verification",
                riskScore: 80
            });

            return res.status(401).json({
                message: "Invalid OTP"
            });
        }

        const token = jwt.sign(
            { id: user._id },
            process.env.JWT_SECRET,
            { expiresIn: "1h" }
        );

        await LoginActivity.create({
            email,
            ipAddress: user.pendingIP,
            device: user.pendingDevice,
            status: "Success",
            riskScore: user.pendingRiskScore,
            suspicious: true
        });

        user.otpHash = undefined;
        user.otpExpires = undefined;
        user.pendingIP = undefined;
        user.pendingDevice = undefined;
        user.pendingRiskScore = undefined;

        await user.save();

        res.json({
            message: "OTP verified. Login successful!",
            token
        });

    } catch (error) {
        console.log(error);

        res.status(500).json({
            message: "OTP verification failed"
        });
    }
});


// UPDATE USER PROFILE
router.put("/profile", authMiddleware, async (req, res) => {
    try {
        const { name, email } = req.body;

        if (!name && !email) {
            return res.status(400).json({
                message: "Provide name or email"
            });
        }

        if (email && email !== req.user.email) {
            const existingUser = await User.findOne({ email });

            if (existingUser) {
                return res.status(400).json({
                    message: "Email already exists"
                });
            }

            req.user.email = email;
        }

        if (name) {
            req.user.name = name;
        }

        await req.user.save();

        res.json({
            message: "Profile updated successfully",
            user: {
                name: req.user.name,
                email: req.user.email
            }
        });

    } catch (error) {
        res.status(500).json({
            message: "Profile update failed"
        });
    }
});


// DELETE USER ACCOUNT
router.delete("/delete-account", authMiddleware, async (req, res) => {
    try {
        const email = req.user.email;

        await LoginActivity.deleteMany({ email });
        await Alert.deleteMany({ email });
        await User.findByIdAndDelete(req.user._id);

        res.json({
            message: "Account deleted successfully"
        });

    } catch (error) {
        res.status(500).json({
            message: "Account deletion failed"
        });
    }
});


// USER LOGOUT
router.post("/logout", (req, res) => {
    res.json({
        message: "Logout successful. Please remove your token from the client."
    });
});


// VIEW LOGIN HISTORY
router.get("/history/:email", async (req, res) => {
    try {
        const history = await LoginActivity.find({
            email: req.params.email
        }).sort({ date: -1 });

        res.json(history);

    } catch (error) {
        res.status(500).json({
            message: "Unable to fetch login history"
        });
    }
});


// VIEW SECURITY ALERTS
router.get("/alerts/:email", async (req, res) => {
    try {
        const alerts = await Alert.find({
            email: req.params.email
        }).sort({ date: -1 });

        res.json(alerts);

    } catch (error) {
        res.status(500).json({
            message: "Unable to fetch security alerts"
        });
    }
});


module.exports = router;
