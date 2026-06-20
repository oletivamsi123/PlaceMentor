const express = require("express");
const { Pool } = require("pg");
const bcrypt = require("bcrypt");
const cors = require("cors");
const jwt = require("jsonwebtoken");
require('dotenv').config();
const app = express();
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || "placementor_secret_key";

app.use(cors());
app.use(express.json());

// ================= DATABASE CONNECTION =================
const db = new Pool({
    connectionString: process.env.DATABASE_URL,
    ssl: {
        rejectUnauthorized: false
    }
});
// ================= CREATE TABLE =================
db.query(`
    CREATE TABLE IF NOT EXISTS users (
        id SERIAL PRIMARY KEY,
        "firstName" TEXT,
        "lastName" TEXT,
        email TEXT UNIQUE,
        phone TEXT,
        password TEXT,
        role TEXT DEFAULT 'user'
    )
`).then(() => {
    console.log("Users table ready");
}).catch(err => {
    console.error("Table creation error:", err.message);
});

// ================= AUTH MIDDLEWARE =================
function requireAuth(req, res, next) {
    const authHeader = req.headers["authorization"];
    const token = authHeader && authHeader.split(" ")[1];

    if (!token) {
        return res.status(401).json({
            success: false,
            message: "Access denied. No token provided."
        });
    }

    try {
        const decoded = jwt.verify(token, JWT_SECRET);
        req.user = decoded;
        next();
    } catch (err) {
        return res.status(401).json({
            success: false,
            message: "Invalid or expired token."
        });
    }
}

// ================= ADMIN MIDDLEWARE =================
function requireAdmin(req, res, next) {
    if (req.user.role !== "admin") {
        return res.status(403).json({
            success: false,
            message: "Access denied. Admins only."
        });
    }
    next();
}

// ================= REGISTER =================
app.post("/register", async (req, res) => {

    const { firstName, lastName, email, phone, password } = req.body;

    if (!firstName || !lastName || !email || !password) {
        return res.status(400).json({
            success: false,
            message: "firstName, lastName, email, and password are required."
        });
    }

    try {

        const hashedPassword = await bcrypt.hash(password, 10);

        await db.query(
            `INSERT INTO users ("firstName", "lastName", email, phone, password)
             VALUES ($1, $2, $3, $4, $5)`,
            [firstName, lastName, email, phone, hashedPassword]
        );

        res.json({
            success: true,
            message: "Registration successful"
        });

    } catch (err) {

        res.status(400).json({
            success: false,
            message: "Email already exists"
        });

    }

});

// ================= LOGIN =================
app.post("/login", async (req, res) => {

    const { email, password } = req.body;

    if (!email || !password) {
        return res.status(400).json({
            success: false,
            message: "Email and password are required."
        });
    }

    try {

        const result = await db.query(
            "SELECT * FROM users WHERE email = $1",
            [email]
        );

        const user = result.rows[0];

        if (!user) {
            return res.status(401).json({
                success: false,
                message: "Invalid email or password."
            });
        }

        const match = await bcrypt.compare(password, user.password);

        if (!match) {
            return res.status(401).json({
                success: false,
                message: "Invalid email or password."
            });
        }

        const token = jwt.sign(
            { id: user.id, role: user.role },
            JWT_SECRET,
            { expiresIn: "7d" }
        );

        res.json({
            success: true,
            message: "Login Successful",
            token,
            user: {
                id: user.id,
                firstName: user.firstName,
                email: user.email,
                role: user.role
            }
        });

    } catch (err) {

        res.status(500).json({
            success: false,
            message: "Server Error"
        });

    }

});

// ================= VIEW USERS (login required) =================
app.get("/users", requireAuth, async (req, res) => {

    try {

        const result = await db.query(
            `SELECT id, "firstName", "lastName", email, phone, role FROM users`
        );

        res.json(result.rows);

    } catch (err) {

        res.status(500).json({
            success: false,
            message: err.message
        });

    }

});

// ================= MAKE ADMIN (admin only) =================
// POST /make-admin  →  body: { "userId": 2 }
app.post("/make-admin", requireAuth, requireAdmin, async (req, res) => {

    const { userId } = req.body;

    if (!userId) {
        return res.status(400).json({
            success: false,
            message: "userId is required."
        });
    }

    try {

        const result = await db.query(
            "UPDATE users SET role = 'admin' WHERE id = $1",
            [userId]
        );

        if (result.rowCount === 0) {
            return res.status(404).json({
                success: false,
                message: "User not found."
            });
        }

        res.json({
            success: true,
            message: `User ${userId} is now an admin.`
        });

    } catch (err) {

        res.status(500).json({
            success: false,
            message: err.message
        });

    }

});

// ================= HOME =================
app.get("/", (req, res) => {
    res.send("PlaceMentor Server Running 🚀");
});

// ================= START SERVER =================
app.listen(PORT, () => {
    console.log(`Server running on http://localhost:${PORT}`);
});