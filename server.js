const express = require("express");
const cors = require("cors");
const bcrypt = require("bcrypt");
const jwt = require("jsonwebtoken");
const crypto = require("crypto");
const path = require("path");
const { Pool } = require("pg");
require("dotenv").config();

const app = express();

app.use(cors());
app.use(express.json());
app.use(express.static(path.join(__dirname, "public")));

const pool = new Pool({
    connectionString: process.env.DATABASE_URL,
    ssl: process.env.DATABASE_URL
        ? { rejectUnauthorized: false }
        : false
});

const JWT_SECRET = process.env.JWT_SECRET;
const ADMIN_SETUP_KEY = process.env.ADMIN_SETUP_KEY;

// DATABASE SETUP

async function setupDatabase() {

    // 1. USERS TABLE
    await pool.query(`
        CREATE TABLE IF NOT EXISTS users (
            id SERIAL PRIMARY KEY,
            name VARCHAR(120) NOT NULL,
            mobile VARCHAR(10) UNIQUE NOT NULL,
            password TEXT NOT NULL,
            role VARCHAR(20) NOT NULL,
            is_active BOOLEAN DEFAULT TRUE,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    `);

    await pool.query(`
        ALTER TABLE users
        ADD COLUMN IF NOT EXISTS is_active BOOLEAN DEFAULT TRUE
    `);


    // 2. BARBERS TABLE
    await pool.query(`
        CREATE TABLE IF NOT EXISTS barbers (
            id SERIAL PRIMARY KEY,
            user_id INTEGER UNIQUE REFERENCES users(id),
            shop_name VARCHAR(150) NOT NULL,
            address TEXT NOT NULL,
            city VARCHAR(100) NOT NULL,
            services JSONB DEFAULT '[]'::jsonb,
            verified BOOLEAN DEFAULT FALSE,
            verification_status VARCHAR(20) DEFAULT 'pending',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    `);

    await pool.query(`
        ALTER TABLE barbers
        ADD COLUMN IF NOT EXISTS verified BOOLEAN DEFAULT FALSE
    `);

    await pool.query(`
        ALTER TABLE barbers
        ADD COLUMN IF NOT EXISTS verification_status
        VARCHAR(20) DEFAULT 'pending'
    `);

    await pool.query(`
        UPDATE barbers
        SET verification_status =
            CASE
                WHEN verified = TRUE THEN 'verified'
                ELSE 'pending'
            END
        WHERE verification_status IS NULL
    `);


    // 3. APPOINTMENTS TABLE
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


    // 4. REVIEWS TABLE
    await pool.query(`
        CREATE TABLE IF NOT EXISTS reviews (
            id SERIAL PRIMARY KEY,
            appointment_id INTEGER UNIQUE REFERENCES appointments(id),
            customer_id INTEGER REFERENCES users(id),
            barber_id INTEGER REFERENCES barbers(id),
            rating INTEGER NOT NULL CHECK (rating BETWEEN 1 AND 5),
            feedback TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    `);

    await pool.query(`
        ALTER TABLE reviews
        ADD COLUMN IF NOT EXISTS appointment_id INTEGER
        REFERENCES appointments(id)
    `);

    await pool.query(`
        CREATE UNIQUE INDEX IF NOT EXISTS
        reviews_appointment_unique
        ON reviews(appointment_id)
        WHERE appointment_id IS NOT NULL
    `);


    console.log("YOUR BARBER Database Ready");
}

// AUTHENTICATION
async function authenticate(req, res, next) {
    const token = req.headers.authorization?.split(" ")[1];

    if (!token) {
        return res.status(401).json({
            success: false,
            message: "Please login first"
        });
    }

    try {
        const decoded = jwt.verify(token, JWT_SECRET);

        const result = await pool.query(
            `SELECT id, name, mobile, role, is_active
             FROM users WHERE id=$1`,
            [decoded.id]
        );

        if (!result.rows.length || !result.rows[0].is_active) {
            return res.status(403).json({
                success: false,
                message: "Your account is inactive"
            });
        }

        const user = result.rows[0];

        if (user.role !== decoded.role) {
            return res.status(401).json({
                success: false,
                message: "Invalid login session"
            });
        }

        req.user = user;
        next();

    } catch (error) {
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

function adminOnly(req, res, next) {
    return allowRole("admin")(req, res, next);
}

// CUSTOMER / BARBER REGISTRATION
app.post("/api/register", async (req, res) => {
    const client = await pool.connect();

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

        if (typeof password !== "string" || password.length < 8) {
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

        await client.query("BEGIN");

        const result = await client.query(
            `INSERT INTO users (name, mobile, password, role)
             VALUES ($1, $2, $3, $4)
             RETURNING id, name, mobile, role`,
            [name.trim(), mobile, hashedPassword, role]
        );

        const user = result.rows[0];

        if (role === "barber") {
            await client.query(
                `INSERT INTO barbers
                (user_id, shop_name, address, city, services)
                VALUES ($1, $2, $3, $4, $5)`,
                [
                    user.id,
                    shop_name,
                    address,
                    city,
                    JSON.stringify(Array.isArray(services) ? services : [])
                ]
            );
        }

        await client.query("COMMIT");

        res.json({
            success: true,
            message: role === "barber"
                ? "Registration successful. Waiting for admin verification."
                : "Registration successful",
            user
        });

    } catch (error) {
        await client.query("ROLLBACK");
        console.error(error);

        res.status(400).json({
            success: false,
            message: error.code === "23505"
                ? "Mobile number already registered"
                : "Registration failed"
        });

    } finally {
        client.release();
    }
});

// ONE-TIME ADMIN SETUP
app.post("/api/admin/setup", async (req, res) => {
    const client = await pool.connect();

    try {
        const { name, mobile, password } = req.body;
        const providedKey = req.headers["x-admin-setup-key"];

        if (!ADMIN_SETUP_KEY || !providedKey) {
            return res.status(403).json({
                success: false,
                message: "Admin setup is not authorized"
            });
        }

        const expected = Buffer.from(ADMIN_SETUP_KEY);
        const provided = Buffer.from(String(providedKey));

        if (
            expected.length !== provided.length ||
            !crypto.timingSafeEqual(expected, provided)
        ) {
            return res.status(403).json({
                success: false,
                message: "Invalid admin setup key"
            });
        }

        if (
            !name || !/^[6-9]\d{9}$/.test(mobile) ||
            typeof password !== "string" || password.length < 12
        ) {
            return res.status(400).json({
                success: false,
                message: "Name, valid mobile and password of at least 12 characters are required"
            });
        }

        await client.query("BEGIN");
        await client.query("SELECT pg_advisory_xact_lock(718223)");

        const existing = await client.query(
            "SELECT id FROM users WHERE role='admin' LIMIT 1"
        );

        if (existing.rows.length) {
            await client.query("ROLLBACK");

            return res.status(403).json({
                success: false,
                message: "Admin account has already been created"
            });
        }

        const hashedPassword = await bcrypt.hash(password, 12);

        const result = await client.query(
            `INSERT INTO users (name, mobile, password, role)
             VALUES ($1, $2, $3, 'admin')
             RETURNING id, name, mobile, role`,
            [name.trim(), mobile, hashedPassword]
        );

        await client.query("COMMIT");

        res.json({
            success: true,
            message: "Admin account created successfully",
            user: result.rows[0]
        });

    } catch (error) {
        await client.query("ROLLBACK");
        console.error(error);

        res.status(400).json({
            success: false,
            message: error.code === "23505"
                ? "Mobile number already registered"
                : "Admin setup failed"
        });

    } finally {
        client.release();
    }
});

// LOGIN: CUSTOMER / BARBER / ADMIN
app.post("/api/login", async (req, res) => {
    try {
        const { mobile, password, role } = req.body;

        if (!mobile || !password || !role) {
            return res.status(400).json({
                success: false,
                message: "Mobile, password and account type are required"
            });
        }

        if (!["customer", "barber", "admin"].includes(role)) {
            return res.status(400).json({
                success: false,
                message: "Invalid account type"
            });
        }

        const result = await pool.query(
            `SELECT * FROM users
             WHERE mobile=$1 AND role=$2`,
            [mobile, role]
        );

        if (!result.rows.length) {
            return res.status(401).json({
                success: false,
                message: "Account not found"
            });
        }

        const user = result.rows[0];

        if (!user.is_active) {
            return res.status(403).json({
                success: false,
                message: "Your account has been blocked"
            });
        }

        const valid = await bcrypt.compare(password, user.password);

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

// VERIFIED BARBER LIST

// BARBER SEARCH BY CITY, AREA OR ANY ADDRESS WORD
app.get("/api/barbers", async (req, res) => {
    try {
        const searchText = String(
            req.query.search || req.query.city || ""
        ).trim();

        const searchTerms = searchText
            .split(/\s+/)
            .filter(Boolean);

        const result = await pool.query(`
            SELECT
                b.id,
                b.shop_name,
                b.address,
                b.city,
                b.services,
                u.name,
                (
                    SELECT ROUND(AVG(r.rating)::numeric, 1)
                    FROM reviews r
                    WHERE r.barber_id = b.id
                ) AS average_rating,
                (
                    SELECT COUNT(*)
                    FROM reviews r
                    WHERE r.barber_id = b.id
                ) AS total_reviews
            FROM barbers b
            JOIN users u ON u.id = b.user_id
            WHERE b.verified = TRUE
            AND u.is_active = TRUE
            AND (
                cardinality($1::text[]) = 0
                OR EXISTS (
                    SELECT 1
                    FROM unnest($1::text[]) AS term
                    WHERE
                        b.shop_name ILIKE '%' || term || '%'
                        OR b.address ILIKE '%' || term || '%'
                        OR b.city ILIKE '%' || term || '%'
                )
            )
            ORDER BY b.id DESC
        `, [searchTerms]);

        res.json({
            success: true,
            barbers: result.rows
        });

    } catch (error) {
        console.error("BARBER SEARCH ERROR:", error);

        res.status(500).json({
            success: false,
            message: "Could not search barbers"
        });
    }
});

// CUSTOMER BOOKING
app.post(
    "/api/appointments",
    authenticate,
    allowRole("customer"),
    async (req, res) => {
        try {
            const {
                barber_id,
                appointment_date,
                appointment_time,
                service
            } = req.body;

            if (!barber_id || !appointment_date ||
                !appointment_time || !service) {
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
                [
                    req.user.id,
                    barber_id,
                    appointment_date,
                    appointment_time,
                    service
                ]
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
    }
);

// CUSTOMER SUBMITS REVIEW
app.post(
    "/api/reviews",
    authenticate,
    allowRole("customer"),
    async (req, res) => {
        try {
            const { appointment_id, rating, feedback } = req.body;

            if (!appointment_id || !rating) {
                return res.status(400).json({
                    success: false,
                    message: "Appointment and rating are required"
                });
            }

            const numericRating = Number(rating);

            if (
                !Number.isInteger(numericRating) ||
                numericRating < 1 ||
                numericRating > 5
            ) {
                return res.status(400).json({
                    success: false,
                    message: "Rating must be between 1 and 5"
                });
            }

            const appointment = await pool.query(
                `SELECT id, customer_id, barber_id, status
                 FROM appointments
                 WHERE id = $1 AND customer_id = $2`,
                [appointment_id, req.user.id]
            );

            if (!appointment.rows.length) {
                return res.status(404).json({
                    success: false,
                    message: "Appointment not found"
                });
            }

            if (appointment.rows[0].status !== "completed") {
                return res.status(400).json({
                    success: false,
                    message: "Only completed appointments can be reviewed"
                });
            }

            const barberId = appointment.rows[0].barber_id;

            const result = await pool.query(
                `INSERT INTO reviews
                 (appointment_id, customer_id, barber_id, rating, feedback)
                 VALUES ($1, $2, $3, $4, $5)
                 RETURNING *`,
                [
                    appointment_id,
                    req.user.id,
                    barberId,
                    numericRating,
                    feedback || null
                ]
            );

            res.json({
                success: true,
                message: "Thank you! Your review has been submitted.",
                review: result.rows[0]
            });

        } catch (error) {
            console.error("REVIEW ERROR:", error);

            res.status(error.code === "23505" ? 409 : 500).json({
                success: false,
                message: error.code === "23505"
                    ? "You have already reviewed this appointment"
                    : "Could not submit review"
            });
        }
    }
);

 // CUSTOMER EDITS THEIR REVIEW
app.patch(
    "/api/reviews/:id",
    authenticate,
    allowRole("customer"),
    async (req, res) => {
        try {
            const reviewId = Number(req.params.id);
            const { rating, feedback } = req.body;

            if (!Number.isInteger(reviewId) || reviewId <= 0) {
                return res.status(400).json({
                    success: false,
                    message: "Invalid review ID"
                });
            }

            const numericRating = Number(rating);

            if (
                !Number.isInteger(numericRating) ||
                numericRating < 1 ||
                numericRating > 5
            ) {
                return res.status(400).json({
                    success: false,
                    message: "Rating must be between 1 and 5"
                });
            }

            const result = await pool.query(`
                UPDATE reviews
                SET rating = $1,
                    feedback = $2
                WHERE id = $3
                AND customer_id = $4
                RETURNING *
            `, [
                numericRating,
                feedback || null,
                reviewId,
                req.user.id
            ]);

            if (!result.rows.length) {
                return res.status(404).json({
                    success: false,
                    message: "Review not found"
                });
            }

            res.json({
                success: true,
                message: "Review updated successfully",
                review: result.rows[0]
            });

        } catch (error) {
            console.error("REVIEW UPDATE ERROR:", error);

            res.status(500).json({
                success: false,
                message: "Could not update review"
            });
        }
    }
);

// CUSTOMER GETS ALL THEIR REVIEWS
app.get(
    "/api/my-reviews",
    authenticate,
    allowRole("customer"),
    async (req, res) => {
        try {
            const result = await pool.query(`
                SELECT
                    r.id,
                    r.appointment_id,
                    r.barber_id,
                    r.rating,
                    r.feedback,
                    r.created_at,
                    b.shop_name
                FROM reviews r
                LEFT JOIN barbers b ON b.id = r.barber_id
                WHERE r.customer_id = $1
                ORDER BY r.created_at DESC
            `, [req.user.id]);

            res.json({
                success: true,
                reviews: result.rows
            });

        } catch (error) {
            console.error("MY REVIEWS ERROR:", error);

            res.status(500).json({
                success: false,
                message: "Could not load your reviews"
            });
        }
    }
);

// CUSTOMER SUBMIT REVIEW
app.post(
    "/api/reviews",
    authenticate,
    allowRole("customer"),
    async (req, res) => {
        try {
            const { appointment_id, rating, feedback } = req.body;

            const appointmentId = Number(appointment_id);
            const stars = Number(rating);

            if (!Number.isInteger(appointmentId) || appointmentId <= 0) {
                return res.status(400).json({
                    success: false,
                    message: "Valid appointment ID is required"
                });
            }

            if (!Number.isInteger(stars) || stars < 1 || stars > 5) {
                return res.status(400).json({
                    success: false,
                    message: "Rating must be between 1 and 5"
                });
            }

            const appointment = await pool.query(
                `SELECT id, barber_id
                 FROM appointments
                 WHERE id = $1
                 AND customer_id = $2
                 AND LOWER(status) = 'completed'`,
                [appointmentId, req.user.id]
            );

            if (!appointment.rows.length) {
                return res.status(400).json({
                    success: false,
                    message: "Only completed appointments can be reviewed"
                });
            }

            const barberId = appointment.rows[0].barber_id;

            const result = await pool.query(
                `INSERT INTO reviews
                (appointment_id, customer_id, barber_id, rating, feedback)
                VALUES ($1, $2, $3, $4, $5)
                RETURNING *`,
                [
                    appointmentId,
                    req.user.id,
                    barberId,
                    stars,
                    String(feedback || "").trim()
                ]
            );

            res.json({
                success: true,
                message: "Review submitted successfully",
                review: result.rows[0]
            });

        } catch (error) {
            console.error("REVIEW ERROR:", error);

            if (error.code === "23505") {
                return res.status(409).json({
                    success: false,
                    message: "You have already reviewed this appointment"
                });
            }

            res.status(500).json({
                success: false,
                message: "Review submission failed"
            });
        }
    }
);
// BARBER VIEW BOOKINGS
app.get(
    "/api/barber/appointments",
    authenticate,
    allowRole("barber"),
    async (req, res) => {
        try {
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

        } catch (error) {
            console.error(error);

            res.status(500).json({
                success: false,
                message: "Could not load appointments"
            });
        }
    }
);

// BARBER ACCEPT / REJECT / COMPLETE
app.patch(
    "/api/barber/appointments/:id",
    authenticate,
    allowRole("barber"),
    async (req, res) => {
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
            console.error(error);

            res.status(500).json({
                success: false,
                message: "Update failed"
            });
        }
    }
);

// CUSTOMER FEEDBACK
app.post(
    "/api/reviews",
    authenticate,
    allowRole("customer"),
    async (req, res) => {
        try {
            const { barber_id, rating, feedback } = req.body;

            if (
                !barber_id ||
                !Number.isInteger(rating) ||
                rating < 1 ||
                rating > 5
            ) {
                return res.status(400).json({
                    success: false,
                    message: "Select a barber and rating from 1 to 5"
                });
            }

            const result = await pool.query(`
                INSERT INTO reviews
                (customer_id, barber_id, rating, feedback)
                SELECT $1, a.barber_id, $3, $4
                FROM appointments a
                WHERE a.customer_id=$1
                AND a.barber_id=$2
                AND a.status='completed'
                AND NOT EXISTS (
                    SELECT 1 FROM reviews r
                    WHERE r.customer_id=$1
                    AND r.barber_id=a.barber_id
                )
                RETURNING *
            `, [
                req.user.id,
                barber_id,
                rating,
                String(feedback || "").slice(0, 1000)
            ]);

            if (!result.rows.length) {
                return res.status(400).json({
                    success: false,
                    message: "Complete an appointment before reviewing. One review per barber is allowed."
                });
            }

            res.json({
                success: true,
                message: "Feedback submitted"
            });

        } catch (error) {
            console.error(error);

            res.status(500).json({
                success: false,
                message: "Feedback failed"
            });
        }
    }
);

// CUSTOMER APPOINTMENT HISTORY

 // CUSTOMER APPOINTMENT HISTORY

app.get(
    "/api/my-appointments",
    authenticate,
    allowRole("customer"),
    async (req, res) => {
        try {
            const result = await pool.query(`
                SELECT
                    a.*,
                    b.shop_name,
                    b.city,
                    r.id AS review_id,
                    r.rating,
                    r.feedback,
                    r.created_at AS review_created_at
                FROM appointments a
                JOIN barbers b ON b.id = a.barber_id
                LEFT JOIN reviews r
                    ON r.appointment_id = a.id
                    AND r.customer_id = a.customer_id
                WHERE a.customer_id = $1
                ORDER BY a.created_at DESC
            `, [req.user.id]);

            res.json({
                success: true,
                appointments: result.rows
            });

        } catch (error) {
            console.error("MY APPOINTMENTS ERROR:", error);

            res.status(500).json({
                success: false,
                message: "Could not load appointment history"
            });
        }
    }
);
// ADMIN DASHBOARD SUMMARY
app.get(
    "/api/admin/summary",
    authenticate,
    adminOnly,
    async (req, res) => {
        try {
            const result = await pool.query(`
                SELECT
                    (SELECT COUNT(*) FROM users WHERE role='customer') AS customers,
                    (SELECT COUNT(*) FROM users WHERE role='barber') AS barbers,
                    (SELECT COUNT(*) FROM barbers WHERE verification_status='pending') AS pending_barbers,
                    (SELECT COUNT(*) FROM barbers WHERE verified=true) AS verified_barbers,
                    (SELECT COUNT(*) FROM appointments) AS appointments,
                    (SELECT COUNT(*) FROM appointments WHERE status='pending') AS pending_appointments
            `);

            res.json({
                success: true,
                summary: result.rows[0]
            });

        } catch (error) {
            console.error(error);

            res.status(500).json({
                success: false,
                message: "Could not load admin summary"
            });
        }
    }
);

// ADMIN: CUSTOMER LIST
app.get(
    "/api/admin/customers",
    authenticate,
    adminOnly,
    async (req, res) => {
        try {
            const result = await pool.query(`
                SELECT id, name, mobile, is_active, created_at
                FROM users
                WHERE role='customer'
                ORDER BY id DESC
            `);

            res.json({
                success: true,
                customers: result.rows
            });

        } catch (error) {
            console.error(error);

            res.status(500).json({
                success: false,
                message: "Could not load customers"
            });
        }
    }
);

// ADMIN: BARBER LIST
app.get(
    "/api/admin/barbers",
    authenticate,
    adminOnly,
    async (req, res) => {
        try {
            const result = await pool.query(`
                SELECT
                    b.id AS barber_id,
                    b.user_id,
                    b.shop_name,
                    b.address,
                    b.city,
                    b.services,
                    b.verified,
                    b.verification_status,
                    b.created_at,
                    u.name,
                    u.mobile,
                    u.is_active
                FROM barbers b
                JOIN users u ON u.id=b.user_id
                ORDER BY b.id DESC
            `);

            res.json({
                success: true,
                barbers: result.rows
            });

        } catch (error) {
            console.error(error);

            res.status(500).json({
                success: false,
                message: "Could not load barbers"
            });
        }
    }
);

// ADMIN: VERIFY OR REJECT BARBER
app.patch(
    "/api/admin/barbers/:id/verification",
    authenticate,
    adminOnly,
    async (req, res) => {
        try {
            const { status } = req.body;

            if (!["verified", "rejected", "pending"].includes(status)) {
                return res.status(400).json({
                    success: false,
                    message: "Status must be verified, rejected or pending"
                });
            }

            const barberId = Number(req.params.id);

            if (!Number.isInteger(barberId) || barberId <= 0) {
                return res.status(400).json({
                    success: false,
                    message: "Invalid barber ID"
                });
            }

            const isVerified = status === "verified";

            const result = await pool.query(`
                UPDATE barbers
                SET verification_status = $1,
                    verified = $2
                WHERE id = $3
                RETURNING *
            `, [
                status,
                isVerified,
                barberId
            ]);

            if (!result.rows.length) {
                return res.status(404).json({
                    success: false,
                    message: "Barber not found"
                });
            }

            res.json({
                success: true,
                message: "Barber verification updated",
                barber: result.rows[0]
            });

        } catch (error) {
            console.error("BARBER VERIFICATION ERROR:", error);

            res.status(500).json({
                success: false,
                message: "Could not update verification: " + error.message
            });
        }
    }
);

// ADMIN: BLOCK / UNBLOCK CUSTOMER OR BARBER
app.patch(
    "/api/admin/users/:id/status",
    authenticate,
    adminOnly,
    async (req, res) => {
        try {
            const { is_active } = req.body;

            if (typeof is_active !== "boolean") {
                return res.status(400).json({
                    success: false,
                    message: "is_active must be true or false"
                });
            }

            const result = await pool.query(`
                UPDATE users
                SET is_active=$1
                WHERE id=$2
                AND role IN ('customer','barber')
                RETURNING id, name, mobile, role, is_active
            `, [is_active, req.params.id]);

            if (!result.rows.length) {
                return res.status(404).json({
                    success: false,
                    message: "Customer or barber not found"
                });
            }

            res.json({
                success: true,
                message: is_active ? "Account unblocked" : "Account blocked",
                user: result.rows[0]
            });

        } catch (error) {
            console.error(error);

            res.status(500).json({
                success: false,
                message: "Could not update account"
            });
        }
    }
);

// ADMIN: ALL APPOINTMENTS
app.get(
    "/api/admin/appointments",
    authenticate,
    adminOnly,
    async (req, res) => {
        try {
            const result = await pool.query(`
                SELECT
                    a.*,
                    c.name AS customer_name,
                    c.mobile AS customer_mobile,
                    b.shop_name,
                    b.city
                FROM appointments a
                JOIN users c ON c.id=a.customer_id
                JOIN barbers b ON b.id=a.barber_id
                ORDER BY a.created_at DESC
                LIMIT 500
            `);

            res.json({
                success: true,
                appointments: result.rows
            });

        } catch (error) {
            console.error(error);

            res.status(500).json({
                success: false,
                message: "Could not load appointments"
            });
        }
    }
);

// HEALTH CHECK
app.get("/api/health", (req, res) => {
    res.json({
        success: true,
        message: "YOUR BARBER server is running"
    });
});

// HOME PAGE
app.get("/", (req, res) => {
    res.sendFile(path.join(__dirname, "public", "index.html"));
});

// START SERVER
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
