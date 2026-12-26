
const express = require("express");
const cors = require("cors");
const bcrypt = require("bcrypt");
const jwt = require("jsonwebtoken");
const { Pool } = require("pg");
require("dotenv").config();

const app = express();

app.use(cors());
app.use(express.json());
app.use(express.static("public"));

const pool = new Pool({
    connectionString: process.env.DATABASE_URL,
    ssl: process.env.DATABASE_URL
        ? { rejectUnauthorized: false }
        : false
});

const JWT_SECRET = process.env.JWT_SECRET;

async function setupDatabase() {
    await pool.query(`
        CREATE TABLE IF NOT EXISTS users (
            id SERIAL PRIMARY KEY,
            name VARCHAR(120) NOT NULL,
            mobile VARCHAR(10) UNIQUE NOT NULL,
            password TEXT NOT NULL,
            role VARCHAR(20) NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    `);

    await pool.query(`
        CREATE TABLE IF NOT EXISTS barbers (
            id SERIAL PRIMARY KEY,
            user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
            shop_name VARCHAR(150) NOT NULL,
            address TEXT NOT NULL,
            city VARCHAR(100) NOT NULL,
            services JSONB DEFAULT '[]',
            verified BOOLEAN DEFAULT FALSE,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    `);

    await pool.query(`
        CREATE TABLE IF NOT EXISTS appointments (
            id SERIAL PRIMARY KEY,
            customer_id INTEGER REFERENCES users(id),
            barber_id INTEGER REFERENCES barbers(id),
            appointment_date DATE NOT NULL,
            appointment_time VARCHAR(20) NOT NULL,
            service VARCHAR(100) NOT NULL,
            status VARCHAR(20) DEFAULT 'pending',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    `);

    await pool.query(`
        CREATE TABLE IF NOT EXISTS reviews (
            id SERIAL PRIMARY KEY,
            customer_id INTEGER REFERENCES users(id),
            barber_id INTEGER REFERENCES barbers(id),
            rating INTEGER CHECK (rating BETWEEN 1 AND 5),
            feedback TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    `);

    console.log("YOUR BARBER Database Ready");
}

function authenticate(req, res, next) {
    const token = req.headers.authorization?.split(" ")[1];

    if (!token) {
        return res.status(401).json({
            success: false,
            message: "Please login first"
        });
    }

    try {
        req.user = jwt.verify(token, JWT_SECRET);
        next();
    } catch {
        res.status(401).json({
            success: false,
            message: "Invalid login session"
        });
    }
}

function allowRole(role) {
    return (req, res, next) => {
        if (req.user.role !== role) {
            return res.status(403).json({
                success: false,
                message: "Access denied"
            });
        }
        next();
    };
}

// CUSTOMER / BARBER REGISTRATION
app.post("/api/register", async (req, res) => {
    try {
        const {
            name, mobile, password, role,
            shop_name, address, city, services
        } = req.body;

        if (!name || !mobile || !password || !role) {
            return res.status(400).json({
                success: false,
                message: "All required fields are needed"
            });
        }

        if (!/^[6-9]\d{9}$/.test(mobile)) {
            return res.status(400).json({
                success: false,
                message: "Enter valid 10 digit mobile number"
            });
        }

        if (password.length < 8) {
            return res.status(400).json({
                success: false,
                message: "Password must be at least 8 characters"
            });
        }

        if (!["customer", "barber"].includes(role)) {
            return res.status(400).json({
                success: false,
                message: "Invalid account type"
            });
        }

        if (role === "barber" && (!shop_name || !address || !city)) {
            return res.status(400).json({
                success: false,
                message: "Shop name, address and city are required"
            });
        }

        const hashedPassword = await bcrypt.hash(password, 12);

        const result = await pool.query(
            `INSERT INTO users (name, mobile, password, role)
             VALUES ($1, $2, $3, $4)
             RETURNING id, name, mobile, role`,
            [name, mobile, hashedPassword, role]
        );

        const user = result.rows[0];

        if (role === "barber") {
            await pool.query(
                `INSERT INTO barbers
                (user_id, shop_name, address, city, services)
                VALUES ($1, $2, $3, $4, $5)`,
                [
                    user.id,
                    shop_name,
                    address,
                    city,
                    JSON.stringify(services || [])
                ]
            );
        }

        res.json({
            success: true,
            message: "Registration successful",
            user
        });

    } catch (error) {
        console.error(error);

        res.status(400).json({
            success: false,
            message: error.code === "23505"
                ? "Mobile number already registered"
                : "Registration failed"
        });
    }
});

// LOGIN
app.post("/api/login", async (req, res) => {
    try {
        const { mobile, password, role } = req.body;

        const result = await pool.query(
            "SELECT * FROM users WHERE mobile=$1 AND role=$2",
            [mobile, role]
        );

        if (!result.rows.length) {
            return res.status(401).json({
                success: false,
                message: "Account not found"
            });
        }

        const user = result.rows[0];

        const valid = await bcrypt.compare(
            password,
            user.password
        );

        if (!valid) {
            return res.status(401).json({
                success: false,
                message: "Incorrect password"
            });
        }

        const token = jwt.sign(
            {
                id: user.id,
                role: user.role
            },
            JWT_SECRET,
            { expiresIn: "7d" }
        );

        res.json({
            success: true,
            message: "Login successful",
            token,
            user: {
                id: user.id,
                name: user.name,
                mobile: user.mobile,
                role: user.role
            }
        });

    } catch (error) {
        console.error(error);
        res.status(500).json({
            success: false,
            message: "Login failed"
        });
    }
});

// BARBER LIST
app.get("/api/barbers", async (req, res) => {
    try {
        const { city } = req.query;

        const result = await pool.query(`
            SELECT b.*, u.name, u.mobile
            FROM barbers b
            JOIN users u ON u.id=b.user_id
            WHERE b.verified=true
            AND ($1::text IS NULL OR LOWER(b.city)=LOWER($1))
            ORDER BY b.id DESC
        `, [city || null]);

        res.json({
            success: true,
            barbers: result.rows
        });

    } catch (error) {
        res.status(500).json({
            success: false,
            message: "Could not load barbers"
        });
    }
});

// CUSTOMER BOOKING
app.post("/api/appointments", authenticate, allowRole("customer"), async (req, res) => {
    try {
        const { barber_id, appointment_date, appointment_time, service } = req.body;

        if (!barber_id || !appointment_date || !appointment_time || !service) {
            return res.status(400).json({
                success: false,
                message: "All booking fields are required"
            });
        }

        const result = await pool.query(
            `INSERT INTO appointments
            (customer_id, barber_id, appointment_date, appointment_time, service)
            SELECT $1, id, $3, $4, $5
            FROM barbers
            WHERE id=$2 AND verified=true
            RETURNING *`,
            [req.user.id, barber_id, appointment_date, appointment_time, service]
        );

        if (!result.rows.length) {
            return res.status(404).json({
                success: false,
                message: "Verified barber not found"
            });
        }

        res.json({
            success: true,
            message: "Appointment request sent",
            appointment: result.rows[0]
        });

    } catch (error) {
        console.error(error);
        res.status(500).json({
            success: false,
            message: "Booking failed"
        });
    }
});

// BARBER VIEW BOOKINGS
app.get("/api/barber/appointments", authenticate, allowRole("barber"), async (req, res) => {
    const result = await pool.query(`
        SELECT a.*, u.name AS customer_name, u.mobile
        FROM appointments a
        JOIN barbers b ON b.id=a.barber_id
        JOIN users u ON u.id=a.customer_id
        WHERE b.user_id=$1
        ORDER BY a.appointment_date DESC
    `, [req.user.id]);

    res.json({
        success: true,
        appointments: result.rows
    });
});

// BARBER ACCEPT / REJECT
app.patch("/api/barber/appointments/:id", authenticate, allowRole("barber"), async (req, res) => {
    try {
        const { status } = req.body;

        if (!["accepted", "rejected", "completed"].includes(status)) {
            return res.status(400).json({
                success: false,
                message: "Invalid appointment status"
            });
        }

        const result = await pool.query(`
            UPDATE appointments a
            SET status=$1
            FROM barbers b
            WHERE a.id=$2
            AND a.barber_id=b.id
            AND b.user_id=$3
            AND (
                (a.status='pending' AND $1 IN ('accepted','rejected'))
                OR (a.status='accepted' AND $1='completed')
            )
            RETURNING a.*
        `, [status, req.params.id, req.user.id]);

        if (!result.rows.length) {
            return res.status(404).json({
                success: false,
                message: "Appointment not found or cannot be updated"
            });
        }

        res.json({
            success: true,
            appointment: result.rows[0]
        });

    } catch (error) {
        res.status(500).json({
            success: false,
            message: "Update failed"
        });
    }
});

// CUSTOMER FEEDBACK
app.post("/api/reviews", authenticate, allowRole("customer"), async (req, res) => {
    try {
        const { barber_id, rating, feedback } = req.body;

        const result = await pool.query(`
            INSERT INTO reviews (customer_id, barber_id, rating, feedback)
            SELECT $1, a.barber_id, $3, $4
            FROM appointments a
            WHERE a.customer_id=$1
            AND a.barber_id=$2
            AND a.status='completed'
            AND NOT EXISTS (
                SELECT 1 FROM reviews r
                WHERE r.customer_id=$1 AND r.barber_id=a.barber_id
            )
            RETURNING *
        `, [req.user.id, barber_id, rating, feedback || ""]);

        if (!result.rows.length) {
            return res.status(400).json({
                success: false,
                message: "Complete an appointment before reviewing"
            });
        }

        res.json({
            success: true,
            message: "Feedback submitted"
        });

    } catch (error) {
        res.status(500).json({
            success: false,
            message: "Feedback failed"
        });
    }
});

// CUSTOMER APPOINTMENT HISTORY
app.get("/api/my-appointments", authenticate, allowRole("customer"), async (req, res) => {
    const result = await pool.query(`
        SELECT a.*, b.shop_name, b.city
        FROM appointments a
        JOIN barbers b ON b.id=a.barber_id
        WHERE a.customer_id=$1
        ORDER BY a.created_at DESC
    `, [req.user.id]);

    res.json({
        success: true,
        appointments: result.rows
    });
});

// HEALTH CHECK
app.get("/api/health", (req, res) => {
    res.json({
        success: true,
        message: "YOUR BARBER server is running"
    });
});

app.get("/", (req, res) => {
    res.sendFile(require("path").join(__dirname, "public", "index.html"));
});

const PORT = process.env.PORT || 3000;

async function startServer() {
    try {
        if (!JWT_SECRET) {
            throw new Error("JWT_SECRET is missing");
        }

        await setupDatabase();

        app.listen(PORT, "0.0.0.0", () => {
            console.log("YOUR BARBER running on port " + PORT);
        });
    } catch (error) {
        console.error("Server startup failed:", error);
        process.exit(1);
    }
}

startServer();
