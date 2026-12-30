const express = require("express");
const cors = require("cors");
const bcrypt = require("bcrypt");
const jwt = require("jsonwebtoken");
const crypto = require("crypto");
const path = require("path");
const { Pool } = require("pg");
const admin = require("firebase-admin");
require("dotenv").config();

const app = express();

app.use(cors());
app.use(express.json({ limit: "5mb" }));
app.use(express.static(path.join(__dirname, "public")));

const pool = new Pool({
    connectionString: process.env.DATABASE_URL,
    ssl: process.env.DATABASE_URL
        ? { rejectUnauthorized: false }
        : false
});

const JWT_SECRET = process.env.JWT_SECRET;
const ADMIN_SETUP_KEY = process.env.ADMIN_SETUP_KEY;
const ADMIN_RECOVERY_KEY = process.env.ADMIN_RECOVERY_KEY;
// FIREBASE ADMIN INITIALIZATION
let firebaseReady = false;

try {
    if (process.env.FIREBASE_SERVICE_ACCOUNT) {
        const serviceAccount = JSON.parse(
            process.env.FIREBASE_SERVICE_ACCOUNT
        );

        if (!admin.apps.length) {
            admin.initializeApp({
                credential: admin.credential.cert(serviceAccount)
            });
        }

        firebaseReady = true;
        console.log("Firebase Admin initialized successfully");
    } else {
        console.log("Firebase Service Account not configured");
    }
} catch (error) {
    console.error("Firebase initialization error:", error.message);
}
// DATABASE SETUP
async function setupDatabase() {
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
        ADD COLUMN IF NOT EXISTS verification_status VARCHAR(20) DEFAULT 'pending'
    `);
await pool.query(`
    ALTER TABLE barbers
    ADD COLUMN IF NOT EXISTS shop_photo TEXT
`);
    await pool.query(`
        UPDATE barbers
        SET verification_status =
            CASE WHEN verified = TRUE THEN 'verified' ELSE 'pending' END
        WHERE verification_status IS NULL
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
            appointment_id INTEGER REFERENCES appointments(id),
            customer_id INTEGER REFERENCES users(id),
            barber_id INTEGER REFERENCES barbers(id),
            rating INTEGER NOT NULL CHECK (rating BETWEEN 1 AND 5),
            feedback TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    `);

    await pool.query(`
        ALTER TABLE reviews
        ADD COLUMN IF NOT EXISTS appointment_id INTEGER REFERENCES appointments(id)
    `);

    await pool.query(`
        CREATE UNIQUE INDEX IF NOT EXISTS reviews_appointment_unique
        ON reviews(appointment_id)
        WHERE appointment_id IS NOT NULL
    `);
// PASSWORD RESET REQUESTS TABLE
await pool.query(`
    CREATE TABLE IF NOT EXISTS password_reset_requests (
        id SERIAL PRIMARY KEY,
        user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        otp_hash TEXT,
        expires_at TIMESTAMP,
        attempts INTEGER DEFAULT 0,
        status VARCHAR(20) DEFAULT 'pending',
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )
`);

await pool.query(`
    CREATE INDEX IF NOT EXISTS
    password_reset_requests_user_idx
    ON password_reset_requests(user_id)
`);
    await pool.query(`
    CREATE TABLE IF NOT EXISTS barber_push_tokens (
        id SERIAL PRIMARY KEY,
        user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        token TEXT NOT NULL UNIQUE,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )
`);

await pool.query(`
    CREATE INDEX IF NOT EXISTS barber_push_tokens_user_idx
    ON barber_push_tokens(user_id)
`);
    await pool.query(`
    CREATE TABLE IF NOT EXISTS customer_push_tokens (
        id SERIAL PRIMARY KEY,
        user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        token TEXT NOT NULL UNIQUE,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )
`);

await pool.query(`
    CREATE INDEX IF NOT EXISTS customer_push_tokens_user_idx
    ON customer_push_tokens(user_id)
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
             FROM users WHERE id = $1`,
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
        return res.status(401).json({
            success: false,
            message: "Invalid login session"
        });
    }
}

function allowRole(role) {
    return (req, res, next) => {
        if (!req.user || req.user.role !== role) {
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
    shop_name, address, city, services, shop_photo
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
 (user_id, shop_name, address, city, services, shop_photo)
 VALUES ($1, $2, $3, $4, $5, $6)`,
                [
    user.id,
    shop_name,
    address,
    city,
    JSON.stringify(Array.isArray(services) ? services : []),
    shop_photo || null
]
            );
        }

        await client.query("COMMIT");

        return res.json({
            success: true,
            message: role === "barber"
                ? "Registration successful. Waiting for admin verification."
                : "Registration successful",
            user
        });
    } catch (error) {
        await client.query("ROLLBACK");
        console.error("REGISTRATION ERROR:", error);

        return res.status(400).json({
            success: false,
            message: error.code === "23505"
                ? "Mobile number already registered"
                : "Registration failed"
        });
    } finally {
        client.release();
    }
});
// BARBER REGISTER PUSH TOKEN
app.post(
    "/api/barber/push-token",
    authenticate,
    allowRole("barber"),
    async (req, res) => {
        try {
            if (!firebaseReady) {
                return res.status(503).json({
                    success: false,
                    message: "Push notification service is not configured"
                });
            }

            const token = String(req.body.token || "").trim();

            if (!token || token.length > 4096) {
                return res.status(400).json({
                    success: false,
                    message: "Valid push token is required"
                });
            }

            await pool.query(
                `INSERT INTO barber_push_tokens (user_id, token)
                 VALUES ($1, $2)
                 ON CONFLICT (token)
                 DO UPDATE SET
                    user_id = EXCLUDED.user_id,
                    updated_at = CURRENT_TIMESTAMP`,
                [req.user.id, token]
            );

            return res.json({
                success: true,
                message: "Push notification token saved"
            });

        } catch (error) {
            console.error("PUSH TOKEN SAVE ERROR:", error.message);

            return res.status(500).json({
                success: false,
                message: "Could not save notification token"
            });
        }
    }
);
// CUSTOMER REGISTER PUSH TOKEN
app.post(
    "/api/customer/push-token",
    authenticate,
    allowRole("customer"),
    async (req, res) => {
        try {
            if (!firebaseReady) {
                return res.status(503).json({
                    success: false,
                    message: "Push notification service is not configured"
                });
            }

            const token = String(req.body.token || "").trim();

            if (!token || token.length > 4096) {
                return res.status(400).json({
                    success: false,
                    message: "Valid push token is required"
                });
            }

            await pool.query(
                `INSERT INTO customer_push_tokens (user_id, token)
                 VALUES ($1, $2)
                 ON CONFLICT (token)
                 DO UPDATE SET
                    user_id = EXCLUDED.user_id,
                    updated_at = CURRENT_TIMESTAMP`,
                [req.user.id, token]
            );

            return res.json({
                success: true,
                message: "Customer push notification token saved"
            });

        } catch (error) {
            console.error("CUSTOMER PUSH TOKEN ERROR:", error.message);

            return res.status(500).json({
                success: false,
                message: "Could not save notification token"
            });
        }
    }
);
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
            !name ||
            !/^[6-9]\d{9}$/.test(mobile) ||
            typeof password !== "string" ||
            password.length < 12
        ) {
            return res.status(400).json({
                success: false,
                message: "Name, valid mobile and password of at least 12 characters are required"
            });
        }

        await client.query("BEGIN");
        await client.query("SELECT pg_advisory_xact_lock(718223)");

        const existing = await client.query(
            "SELECT id FROM users WHERE role = 'admin' LIMIT 1"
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

        return res.json({
            success: true,
            message: "Admin account created successfully",
            user: result.rows[0]
        });
    } catch (error) {
        await client.query("ROLLBACK");
        console.error("ADMIN SETUP ERROR:", error);

        return res.status(400).json({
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
            `SELECT * FROM users WHERE mobile = $1 AND role = $2`,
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
            { id: user.id, role: user.role },
            JWT_SECRET,
            { expiresIn: "30d" }
        );

        return res.json({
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
        console.error("LOGIN ERROR:", error);
        return res.status(500).json({
            success: false,
            message: "Login failed"
        });
    }
});

// BARBER SEARCH BY NAME, AREA, ADDRESS OR CITY
app.get("/api/barbers", async (req, res) => {
    try {
        const searchText = String(
            req.query.search || req.query.city || ""
        ).trim();

        const searchTerms = searchText.split(/\s+/).filter(Boolean);

        const result = await pool.query(`
            SELECT
                b.id,
                b.shop_name,
                b.address,
                b.city,
                b.services,
                b.shop_photo,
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
                      WHERE b.shop_name ILIKE '%' || term || '%'
                         OR b.address ILIKE '%' || term || '%'
                         OR b.city ILIKE '%' || term || '%'
                  )
              )
            ORDER BY b.id DESC
        `, [searchTerms]);

        return res.json({
            success: true,
            barbers: result.rows
        });
    } catch (error) {
        console.error("BARBER SEARCH ERROR:", error);
        return res.status(500).json({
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
                 WHERE id = $2 AND verified = TRUE
                 RETURNING *`,
                [req.user.id, barber_id, appointment_date, appointment_time, service]
            );

            if (!result.rows.length) {
                return res.status(404).json({
                    success: false,
                    message: "Verified barber not found"
                });
            }
// SEND PUSH NOTIFICATION TO BARBER
try {
    const tokenResult = await pool.query(
        `SELECT t.token
         FROM barber_push_tokens t
         JOIN barbers b ON b.user_id = t.user_id
         WHERE b.id = $1`,
        [barber_id]
    );

    const tokens = tokenResult.rows.map(row => row.token);

    if (firebaseReady && tokens.length > 0) {
        const response = await admin.messaging().sendEachForMulticast({
            tokens: tokens,
            data: {
                title: "YOUR BARBER",
                body: "New Appointment Received!"
            },
            webpush: {
                fcmOptions: {
                    link: "https://your-barber.onrender.com/barber.html"
                }
            }
        });

        const invalidTokens = [];

        response.responses.forEach((item, index) => {
            if (
                !item.success &&
                (
                    item.error?.code === "messaging/registration-token-not-registered" ||
                    item.error?.code === "messaging/invalid-registration-token"
                )
            ) {
                invalidTokens.push(tokens[index]);
            }
        });

        if (invalidTokens.length > 0) {
            await pool.query(
                `DELETE FROM barber_push_tokens
                 WHERE token = ANY($1::text[])`,
                [invalidTokens]
            );
        }
    }

} catch (pushError) {
    console.error("PUSH SEND ERROR:", pushError.message);
}
            return res.json({
                success: true,
                message: "Appointment request sent",
                appointment: result.rows[0]
            });
        } catch (error) {
            console.error("BOOKING ERROR:", error);
            return res.status(500).json({
                success: false,
                message: "Booking failed"
            });
        }
    }
);

// CUSTOMER SUBMITS ONE REVIEW FOR A COMPLETED APPOINTMENT
app.post(
    "/api/reviews",
    authenticate,
    allowRole("customer"),
    async (req, res) => {
        try {
            const appointmentId = Number(req.body.appointment_id);
            const rating = Number(req.body.rating);
            const feedback = String(req.body.feedback || "").trim().slice(0, 1000);

            if (!Number.isInteger(appointmentId) || appointmentId <= 0) {
                return res.status(400).json({
                    success: false,
                    message: "Valid appointment ID is required"
                });
            }

            if (!Number.isInteger(rating) || rating < 1 || rating > 5) {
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
                    message: "Only your completed appointments can be reviewed"
                });
            }

            const result = await pool.query(
                `INSERT INTO reviews
                 (appointment_id, customer_id, barber_id, rating, feedback)
                 VALUES ($1, $2, $3, $4, $5)
                 RETURNING *`,
                [
                    appointmentId,
                    req.user.id,
                    appointment.rows[0].barber_id,
                    rating,
                    feedback || null
                ]
            );

            return res.json({
                success: true,
                message: "Review submitted successfully",
                review: result.rows[0]
            });
        } catch (error) {
            console.error("REVIEW SUBMIT ERROR:", error);

            if (error.code === "23505") {
                return res.status(409).json({
                    success: false,
                    message: "You have already reviewed this appointment"
                });
            }

            return res.status(500).json({
                success: false,
                message: "Could not submit review"
            });
        }
    }
);

// CUSTOMER EDITS THEIR OWN REVIEW
app.patch(
    "/api/reviews/:id",
    authenticate,
    allowRole("customer"),
    async (req, res) => {
        try {
            const reviewId = Number(req.params.id);
            const rating = Number(req.body.rating);
            const feedback = String(req.body.feedback || "").trim().slice(0, 1000);

            if (!Number.isInteger(reviewId) || reviewId <= 0) {
                return res.status(400).json({
                    success: false,
                    message: "Invalid review ID"
                });
            }

            if (!Number.isInteger(rating) || rating < 1 || rating > 5) {
                return res.status(400).json({
                    success: false,
                    message: "Rating must be between 1 and 5"
                });
            }

            const result = await pool.query(
                `UPDATE reviews
                 SET rating = $1, feedback = $2
                 WHERE id = $3 AND customer_id = $4
                 RETURNING *`,
                [rating, feedback || null, reviewId, req.user.id]
            );

            if (!result.rows.length) {
                return res.status(404).json({
                    success: false,
                    message: "Review not found"
                });
            }

            return res.json({
                success: true,
                message: "Review updated successfully",
                review: result.rows[0]
            });
        } catch (error) {
            console.error("REVIEW UPDATE ERROR:", error);
            return res.status(500).json({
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

            return res.json({
                success: true,
                reviews: result.rows
            });
        } catch (error) {
            console.error("MY REVIEWS ERROR:", error);
            return res.status(500).json({
                success: false,
                message: "Could not load your reviews"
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
                JOIN barbers b ON b.id = a.barber_id
                JOIN users u ON u.id = a.customer_id
                WHERE b.user_id = $1
                ORDER BY a.appointment_date DESC, a.appointment_time DESC
            `, [req.user.id]);

            return res.json({
                success: true,
                appointments: result.rows
            });
        } catch (error) {
            console.error("BARBER APPOINTMENTS ERROR:", error);
            return res.status(500).json({
                success: false,
                message: "Could not load appointments"
            });
        }
    }
);
app.get(
    "/api/barber/profile",
    authenticate,
    allowRole("barber"),
    async (req, res) => {
        try {
            const result = await pool.query(
                `SELECT
                    b.id,
                    b.user_id,
                    b.shop_name,
                    b.address,
                    b.city,
                    b.services,
                    b.shop_photo,
                    b.verified,
                    u.name
                 FROM barbers b
                 JOIN users u ON u.id = b.user_id
                 WHERE b.user_id = $1`,
                [req.user.id]
            );

            if (!result.rows.length) {
                return res.status(404).json({
                    success: false,
                    message: "Shop profile not found"
                });
            }

            return res.json({
                success: true,
                barber: result.rows[0]
            });

        } catch (error) {
            console.error("BARBER PROFILE LOAD ERROR:", error);

            return res.status(500).json({
                success: false,
                message: "Could not load shop profile"
            });
        }
    }
);
app.patch(
    "/api/barber/profile",
    authenticate,
    allowRole("barber"),
    async (req, res) => {
        try {
            const {
                shop_name,
                address,
                city,
                services,
                shop_photo
            } = req.body;

            const photo = shop_photo || null;

            if (photo && !/^data:image\/(jpeg|png|webp);base64,/.test(photo)) {
                return res.status(400).json({
                    success: false,
                    message: "Invalid shop photo"
                });
            }

            const result = await pool.query(
                `UPDATE barbers
                 SET shop_name = COALESCE($1, shop_name),
                     address = COALESCE($2, address),
                     city = COALESCE($3, city),
                     services = COALESCE($4, services),
                     shop_photo = COALESCE($5, shop_photo)
                 WHERE user_id = $6
                 RETURNING *`,
                [
                    shop_name || null,
                    address || null,
                    city || null,
                    Array.isArray(services) ? JSON.stringify(services) : null,
                    photo,
                    req.user.id
                ]
            );

            if (!result.rows.length) {
                return res.status(404).json({
                    success: false,
                    message: "Barber profile not found"
                });
            }

            return res.json({
                success: true,
                message: "Shop profile updated successfully",
                barber: result.rows[0]
            });

        } catch (error) {
            console.error("BARBER PROFILE UPDATE ERROR:", error);
            return res.status(500).json({
                success: false,
                message: "Could not update shop profile"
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
                SET status = $1
                FROM barbers b
                WHERE a.id = $2
                  AND a.barber_id = b.id
                  AND b.user_id = $3
                  AND (
                      (a.status = 'pending' AND $1 IN ('accepted', 'rejected'))
                      OR (a.status = 'accepted' AND $1 = 'completed')
                  )
                RETURNING a.*
            `, [status, req.params.id, req.user.id]);

            if (!result.rows.length) {
                return res.status(404).json({
                    success: false,
                    message: "Appointment not found or cannot be updated"
                });
            }

            const appointment = result.rows[0];

            // SEND NOTIFICATION TO CUSTOMER
            try {
                const tokenResult = await pool.query(
                    `SELECT token
                     FROM customer_push_tokens
                     WHERE user_id = $1`,
                    [appointment.customer_id]
                );

                const tokens = tokenResult.rows.map(row => row.token);

                let notificationBody = "";

                if (status === "accepted") {
                    notificationBody = "Your appointment has been accepted!";
                } else if (status === "rejected") {
                    notificationBody = "Your appointment has been rejected.";
                } else if (status === "completed") {
                    notificationBody = "Your appointment has been completed!";
                }

                if (firebaseReady && tokens.length > 0) {
                    const pushResponse = await admin.messaging()
                        .sendEachForMulticast({
                            tokens: tokens,
                            data: {
                                title: "YOUR BARBER",
                                body: notificationBody
                            },
                            webpush: {
                                fcmOptions: {
                                    link: "https://your-barber.onrender.com/customer.html"
                                }
                            }
                        });

                    const invalidTokens = [];

                    pushResponse.responses.forEach((item, index) => {
                        if (
                            !item.success &&
                            (
                                item.error?.code === "messaging/registration-token-not-registered" ||
                                item.error?.code === "messaging/invalid-registration-token"
                            )
                        ) {
                            invalidTokens.push(tokens[index]);
                        }
                    });

                    if (invalidTokens.length > 0) {
                        await pool.query(
                            `DELETE FROM customer_push_tokens
                             WHERE token = ANY($1::text[])`,
                            [invalidTokens]
                        );
                    }
                }

            } catch (pushError) {
                console.error("CUSTOMER PUSH ERROR:", pushError.message);
            }

            return res.json({
                success: true,
                appointment: appointment
            });

        } catch (error) {
            console.error("APPOINTMENT STATUS ERROR:", error);

            return res.status(500).json({
                success: false,
                message: "Update failed"
            });
        }
    }
);
// CUSTOMER APPOINTMENT HISTORY INCLUDING REVIEW DETAILS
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

            return res.json({
                success: true,
                appointments: result.rows
            });
        } catch (error) {
            console.error("MY APPOINTMENTS ERROR:", error);
            return res.status(500).json({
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
                    (SELECT COUNT(*) FROM users WHERE role = 'customer') AS customers,
                    (SELECT COUNT(*) FROM users WHERE role = 'barber') AS barbers,
                    (SELECT COUNT(*) FROM barbers WHERE verification_status = 'pending') AS pending_barbers,
                    (SELECT COUNT(*) FROM barbers WHERE verified = TRUE) AS verified_barbers,
                    (SELECT COUNT(*) FROM appointments) AS appointments,
                    (SELECT COUNT(*) FROM appointments WHERE status = 'pending') AS pending_appointments
            `);

            return res.json({
                success: true,
                summary: result.rows[0]
            });
        } catch (error) {
            console.error("ADMIN SUMMARY ERROR:", error);
            return res.status(500).json({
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
                WHERE role = 'customer'
                ORDER BY id DESC
            `);

            return res.json({
                success: true,
                customers: result.rows
            });
        } catch (error) {
            console.error("ADMIN CUSTOMERS ERROR:", error);
            return res.status(500).json({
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
                JOIN users u ON u.id = b.user_id
                ORDER BY b.id DESC
            `);

            return res.json({
                success: true,
                barbers: result.rows
            });
        } catch (error) {
            console.error("ADMIN BARBERS ERROR:", error);
            return res.status(500).json({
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

            const result = await pool.query(`
                UPDATE barbers
                SET verification_status = $1,
                    verified = $2
                WHERE id = $3
                RETURNING *
            `, [status, status === "verified", barberId]);

            if (!result.rows.length) {
                return res.status(404).json({
                    success: false,
                    message: "Barber not found"
                });
            }

            return res.json({
                success: true,
                message: "Barber verification updated",
                barber: result.rows[0]
            });
        } catch (error) {
            console.error("BARBER VERIFICATION ERROR:", error);
            return res.status(500).json({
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
                SET is_active = $1
                WHERE id = $2
                  AND role IN ('customer', 'barber')
                RETURNING id, name, mobile, role, is_active
            `, [is_active, req.params.id]);

            if (!result.rows.length) {
                return res.status(404).json({
                    success: false,
                    message: "Customer or barber not found"
                });
            }

            return res.json({
                success: true,
                message: is_active ? "Account unblocked" : "Account blocked",
                user: result.rows[0]
            });
        } catch (error) {
            console.error("ADMIN USER STATUS ERROR:", error);
            return res.status(500).json({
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
                JOIN users c ON c.id = a.customer_id
                JOIN barbers b ON b.id = a.barber_id
                ORDER BY a.created_at DESC
                LIMIT 500
            `);

            return res.json({
                success: true,
                appointments: result.rows
            });
        } catch (error) {
            console.error("ADMIN APPOINTMENTS ERROR:", error);
            return res.status(500).json({
                success: false,
                message: "Could not load appointments"
            });
        }
    }
);

// ADMIN: ALL CUSTOMER REVIEWS
app.get(
    "/api/admin/reviews",
    authenticate,
    adminOnly,
    async (req, res) => {
        try {
            const result = await pool.query(`
                SELECT
                    r.id,
                    r.appointment_id,
                    r.rating,
                    r.feedback,
                    r.created_at,
                    c.name AS customer_name,
                    c.mobile AS customer_mobile,
                    b.shop_name
                FROM reviews r
                LEFT JOIN users c ON c.id = r.customer_id
                LEFT JOIN barbers b ON b.id = r.barber_id
                ORDER BY r.created_at DESC
                LIMIT 500
            `);

            return res.json({
                success: true,
                reviews: result.rows
            });
        } catch (error) {
            console.error("ADMIN REVIEWS ERROR:", error);
            return res.status(500).json({
                success: false,
                message: "Could not load reviews"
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

        // CHANGE PASSWORD API
        app.post("/api/change-password", authenticate, async (req, res) => {
            try {
                const { oldPassword, newPassword, confirmPassword } = req.body;

                if (!oldPassword || !newPassword || !confirmPassword) {
                    return res.status(400).json({
                        success: false,
                        message: "Please fill all password fields"
                    });
                }

                if (newPassword.length < 8) {
                    return res.status(400).json({
                        success: false,
                        message: "New password must be at least 8 characters"
                    });
                }

                if (newPassword !== confirmPassword) {
                    return res.status(400).json({
                        success: false,
                        message: "New password and confirm password do not match"
                    });
                }

                const result = await pool.query(
                    "SELECT id, password FROM users WHERE id = $1",
                    [req.user.id]
                );

                if (!result.rows.length) {
                    return res.status(404).json({
                        success: false,
                        message: "User not found"
                    });
                }

                const passwordMatch = await bcrypt.compare(
                    oldPassword,
                    result.rows[0].password
                );

                if (!passwordMatch) {
                    return res.status(400).json({
                        success: false,
                        message: "Old password is incorrect"
                    });
                }

                const hashedPassword = await bcrypt.hash(newPassword, 12);

                await pool.query(
                    "UPDATE users SET password = $1 WHERE id = $2",
                    [hashedPassword, req.user.id]
                );

                return res.json({
                    success: true,
                    message: "Password changed successfully"
                });

            } catch (error) {
                console.error("CHANGE PASSWORD ERROR:", error);

                return res.status(500).json({
                    success: false,
                    message: "Server error while changing password"
                });
            }
        });

        // CUSTOMER / BARBER FORGOT PASSWORD REQUEST
        app.post("/api/password-reset/request", async (req, res) => {
            try {
                const { mobile, role } = req.body;

                if (!mobile || !role) {
                    return res.status(400).json({
                        success: false,
                        message: "Mobile number and role are required"
                    });
                }

                if (
                    !/^[6-9]\d{9}$/.test(String(mobile)) ||
                    !["customer", "barber"].includes(role)
                ) {
                    return res.status(400).json({
                        success: false,
                        message: "Invalid details"
                    });
                }

                const userResult = await pool.query(
                    `SELECT id FROM users
                     WHERE mobile = $1
                     AND role = $2
                     AND is_active = TRUE`,
                    [mobile, role]
                );

                if (userResult.rows.length > 0) {
                    const userId = userResult.rows[0].id;

                    const existing = await pool.query(
                        `SELECT id FROM password_reset_requests
                         WHERE user_id = $1
                         AND status = 'pending'
                         ORDER BY created_at DESC
                         LIMIT 1`,
                        [userId]
                    );

                    if (existing.rows.length > 0) {
                        await pool.query(
                            `UPDATE password_reset_requests
                             SET otp_hash = NULL,
                                 expires_at = NULL,
                                 attempts = 0,
                                 created_at = CURRENT_TIMESTAMP
                             WHERE id = $1`,
                            [existing.rows[0].id]
                        );
                    } else {
                        await pool.query(
                            `INSERT INTO password_reset_requests (user_id)
                             VALUES ($1)`,
                            [userId]
                        );
                    }
                }

                return res.json({
                    success: true,
                    message: "If the account exists, your password reset request has been received. Please contact support."
                });

            } catch (error) {
                console.error("PASSWORD RESET REQUEST ERROR:", error);

                return res.status(500).json({
                    success: false,
                    message: "Server error. Please try again."
                });
            }
        });

        // ADMIN - VIEW PASSWORD RESET REQUESTS
        app.get(
            "/api/admin/password-reset/requests",
            authenticate,
            adminOnly,
            async (req, res) => {
                try {
                    const result = await pool.query(`
                        SELECT
                            pr.id AS request_id,
                            u.id AS user_id,
                            u.name,
                            u.mobile,
                            u.role,
                            pr.status,
                            pr.created_at,
                            pr.expires_at
                        FROM password_reset_requests pr
                        JOIN users u ON u.id = pr.user_id
                        WHERE pr.status = 'pending'
                        ORDER BY pr.created_at DESC
                        LIMIT 100
                    `);

                    return res.json({
                        success: true,
                        requests: result.rows
                    });

                } catch (error) {
                    console.error("ADMIN PASSWORD RESET REQUESTS ERROR:", error);

                    return res.status(500).json({
                        success: false,
                        message: "Unable to load password reset requests"
                    });
                }
            }
        );

        // ADMIN - GENERATE CUSTOMER / BARBER OTP
        app.post(
            "/api/admin/password-reset/requests/:id/generate-otp",
            authenticate,
            adminOnly,
            async (req, res) => {
                try {
                    const requestId = Number(req.params.id);

                    if (!Number.isInteger(requestId) || requestId <= 0) {
                        return res.status(400).json({
                            success: false,
                            message: "Invalid request ID"
                        });
                    }

                    const result = await pool.query(
                        `SELECT id, user_id
                         FROM password_reset_requests
                         WHERE id = $1
                         AND status = 'pending'`,
                        [requestId]
                    );

                    if (!result.rows.length) {
                        return res.status(404).json({
                            success: false,
                            message: "Pending request not found"
                        });
                    }

                    const otp = crypto.randomInt(100000, 1000000).toString();
                    const otpHash = await bcrypt.hash(otp, 12);

                    await pool.query(
                        `UPDATE password_reset_requests
                         SET otp_hash = $1,
                             expires_at = NOW() + INTERVAL '5 minutes',
                             attempts = 0
                         WHERE id = $2`,
                        [otpHash, requestId]
                    );

                    return res.json({
                        success: true,
                        message: "OTP generated. Tell this OTP to the customer by phone.",
                        otp,
                        expiresIn: "5 minutes"
                    });

                } catch (error) {
                    console.error("GENERATE OTP ERROR:", error);

                    return res.status(500).json({
                        success: false,
                        message: "Unable to generate OTP"
                    });
                }
            }
        );

        // VERIFY CUSTOMER / BARBER OTP
        app.post("/api/password-reset/verify", async (req, res) => {
            try {
                const { mobile, role, otp } = req.body;

                if (!mobile || !role || !otp) {
                    return res.status(400).json({
                        success: false,
                        message: "All fields are required"
                    });
                }

                if (
                    !/^[6-9]\d{9}$/.test(String(mobile)) ||
                    !["customer", "barber"].includes(role) ||
                    !/^\d{6}$/.test(String(otp))
                ) {
                    return res.status(400).json({
                        success: false,
                        message: "Invalid details or OTP"
                    });
                }

                const result = await pool.query(
                    `SELECT
                        pr.id,
                        pr.otp_hash,
                        pr.expires_at,
                        pr.attempts,
                        u.id AS user_id
                     FROM password_reset_requests pr
                     JOIN users u ON u.id = pr.user_id
                     WHERE u.mobile = $1
                       AND u.role = $2
                       AND u.is_active = TRUE
                       AND pr.status = 'pending'
                     ORDER BY pr.created_at DESC
                     LIMIT 1`,
                    [mobile, role]
                );

                if (!result.rows.length) {
                    return res.status(400).json({
                        success: false,
                        message: "Invalid or expired OTP"
                    });
                }

                const request = result.rows[0];

                if (
                    !request.otp_hash ||
                    !request.expires_at ||
                    new Date(request.expires_at) <= new Date()
                ) {
                    return res.status(400).json({
                        success: false,
                        message: "OTP expired. Please request a new OTP."
                    });
                }

                if (request.attempts >= 5) {
                    return res.status(429).json({
                        success: false,
                        message: "Too many attempts. Please request a new OTP."
                    });
                }

                const isValid = await bcrypt.compare(
                    String(otp),
                    request.otp_hash
                );

                if (!isValid) {
                    await pool.query(
                        `UPDATE password_reset_requests
                         SET attempts = attempts + 1,
                             otp_hash = CASE
                                 WHEN attempts + 1 >= 5 THEN NULL
                                 ELSE otp_hash
                             END
                         WHERE id = $1`,
                        [request.id]
                    );

                    return res.status(400).json({
                        success: false,
                        message: "Incorrect OTP"
                    });
                }

                const consumed = await pool.query(
                    `UPDATE password_reset_requests
                     SET status = 'verified',
                         otp_hash = NULL,
                         expires_at = NOW() + INTERVAL '10 minutes'
                     WHERE id = $1
                       AND status = 'pending'
                       AND expires_at > NOW()
                     RETURNING id`,
                    [request.id]
                );

                if (!consumed.rows.length) {
                    return res.status(400).json({
                        success: false,
                        message: "OTP expired or already used"
                    });
                }

                const resetToken = jwt.sign(
                    {
                        userId: request.user_id,
                        requestId: request.id,
                        purpose: "password_reset"
                    },
                    JWT_SECRET,
                    { expiresIn: "10m" }
                );

                return res.json({
                    success: true,
                    message: "OTP verified successfully",
                    resetToken
                });

            } catch (error) {
                console.error("VERIFY OTP ERROR:", error);

                return res.status(500).json({
                    success: false,
                    message: "Unable to verify OTP"
                });
            }
        });

        // COMPLETE CUSTOMER / BARBER PASSWORD RESET
        app.post("/api/password-reset/complete", async (req, res) => {
            const client = await pool.connect();

            try {
                const { resetToken, newPassword, confirmPassword } = req.body;

                if (!resetToken || !newPassword || !confirmPassword) {
                    return res.status(400).json({
                        success: false,
                        message: "All fields are required"
                    });
                }

                if (
                    typeof newPassword !== "string" ||
                    newPassword.length < 8
                ) {
                    return res.status(400).json({
                        success: false,
                        message: "Password must be at least 8 characters"
                    });
                }

                if (newPassword !== confirmPassword) {
                    return res.status(400).json({
                        success: false,
                        message: "Passwords do not match"
                    });
                }

                let decoded;

                try {
                    decoded = jwt.verify(resetToken, JWT_SECRET);
                } catch (error) {
                    return res.status(401).json({
                        success: false,
                        message: "Reset session expired. Verify OTP again."
                    });
                }

                if (
                    decoded.purpose !== "password_reset" ||
                    !decoded.userId ||
                    !decoded.requestId
                ) {
                    return res.status(401).json({
                        success: false,
                        message: "Invalid reset token"
                    });
                }

                await client.query("BEGIN");

                const requestResult = await client.query(
                    `SELECT pr.id, pr.user_id
                     FROM password_reset_requests pr
                     JOIN users u ON u.id = pr.user_id
                     WHERE pr.id = $1
                       AND pr.user_id = $2
                       AND pr.status = 'verified'
                       AND pr.expires_at > NOW()
                       AND u.role IN ('customer', 'barber')
                       AND u.is_active = TRUE
                     FOR UPDATE OF pr`,
                    [decoded.requestId, decoded.userId]
                );

                if (!requestResult.rows.length) {
                    await client.query("ROLLBACK");

                    return res.status(400).json({
                        success: false,
                        message: "Reset session expired or already used"
                    });
                }

                const hashedPassword = await bcrypt.hash(newPassword, 12);

                await client.query(
                    "UPDATE users SET password = $1 WHERE id = $2",
                    [hashedPassword, decoded.userId]
                );

                await client.query(
                    `UPDATE password_reset_requests
                     SET status = 'completed',
                         otp_hash = NULL,
                         expires_at = NULL
                     WHERE id = $1`,
                    [decoded.requestId]
                );

                await client.query("COMMIT");

                return res.json({
                    success: true,
                    message: "Password reset successfully. Please login."
                });

            } catch (error) {
                await client.query("ROLLBACK");

                console.error("COMPLETE PASSWORD RESET ERROR:", error);

                return res.status(500).json({
                    success: false,
                    message: "Unable to reset password"
                });

            } finally {
                client.release();
            }
        });

        // ADMIN FORGOT PASSWORD - OWNER RECOVERY
        app.post("/api/admin/password-recovery", async (req, res) => {
            try {
                const {
                    mobile,
                    recoveryKey,
                    newPassword,
                    confirmPassword
                } = req.body;

                if (!ADMIN_RECOVERY_KEY) {
                    return res.status(503).json({
                        success: false,
                        message: "Admin recovery is not configured"
                    });
                }

                if (
                    !mobile ||
                    !recoveryKey ||
                    !newPassword ||
                    !confirmPassword
                ) {
                    return res.status(400).json({
                        success: false,
                        message: "Please fill all fields"
                    });
                }

                if (!/^[6-9]\d{9}$/.test(String(mobile))) {
                    return res.status(400).json({
                        success: false,
                        message: "Enter a valid admin mobile number"
                    });
                }

                if (
                    typeof newPassword !== "string" ||
                    newPassword.length < 12
                ) {
                    return res.status(400).json({
                        success: false,
                        message: "New password must be at least 12 characters"
                    });
                }

                if (newPassword !== confirmPassword) {
                    return res.status(400).json({
                        success: false,
                        message: "Passwords do not match"
                    });
                }

                const expected = Buffer.from(ADMIN_RECOVERY_KEY);
                const provided = Buffer.from(String(recoveryKey));

                if (
                    expected.length !== provided.length ||
                    !crypto.timingSafeEqual(expected, provided)
                ) {
                    return res.status(403).json({
                        success: false,
                        message: "Invalid recovery key"
                    });
                }

                const admin = await pool.query(
                    `SELECT id
                     FROM users
                     WHERE mobile = $1
                       AND role = 'admin'
                     LIMIT 1`,
                    [mobile]
                );

                if (!admin.rows.length) {
                    return res.status(404).json({
                        success: false,
                        message: "Admin account not found"
                    });
                }

                const hashedPassword = await bcrypt.hash(newPassword, 12);

                await pool.query(
                    `UPDATE users
                     SET password = $1
                     WHERE id = $2
                       AND role = 'admin'`,
                    [hashedPassword, admin.rows[0].id]
                );

                console.log("Admin password recovered successfully.");

                return res.json({
                    success: true,
                    message: "Admin password reset successfully. Please login."
                });

            } catch (error) {
                console.error("ADMIN PASSWORD RECOVERY ERROR:", error);

                return res.status(500).json({
                    success: false,
                    message: "Admin password recovery failed"
                });
            }
        });

        // START SERVER
        app.listen(PORT, "0.0.0.0", () => {
            console.log("YOUR BARBER running on port " + PORT);
        });

    } catch (error) {
        console.error("Server startup failed:", error);
        process.exit(1);
    }
}

startServer();
