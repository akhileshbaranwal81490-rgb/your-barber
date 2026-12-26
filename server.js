
const express = require("express");
const app = express();

app.use(express.json());

app.get("/", (req, res) => {
    res.send(`
    <!DOCTYPE html>
    <html lang="en">
    <head>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0">
        <title>YOUR BARBER</title>
        <style>
            body {
                margin: 0;
                background: #111;
                color: white;
                font-family: Arial;
                text-align: center;
                padding: 80px 15px;
            }
            h1 {
                color: #d6ae62;
                font-size: 42px;
            }
            p { color: #ddd; }
            button {
                background: #d6ae62;
                border: 0;
                padding: 14px 28px;
                border-radius: 8px;
                font-size: 16px;
            }
        </style>
    </head>
    <body>
        <h1>YOUR BARBER</h1>
        <h2>Find Your Barber. Book Your Style.</h2>
        <p>India's Barber Appointment Platform</p>
        <button>Coming Soon</button>
    </body>
    </html>
    `);
});

const PORT = process.env.PORT || 3000;

app.listen(PORT, "0.0.0.0", () => {
    console.log("YOUR BARBER running on port " + PORT);
});
