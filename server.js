/** @format */

const express = require("express");
const sqlite3 = require("sqlite3").verbose();
const cors = require("cors");
const bcrypt = require("bcryptjs");

const app = express();
app.use(cors());
app.use(express.json()); // Parse JSON body

// Connect to SQLite
const db = new sqlite3.Database("./mydb.sqlite", (err) => {
  if (err) console.error("❌ Database error:", err.message);
  else console.log("✅ Connected to SQLite database");
});

// Create table if not exists
db.run(`CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE,
    email TEXT ,
    password TEXT,
    security_question TEXT,
    security_answer TEXT,
    account_status TEXT DEFAULT 'live'
)`);

// API: Insert user
app.post("/register", async (req, res) => {
  const { username, email, password, securityQuestion, securityAnswer } =
    req.body;
  // 🔐 Hash the password before saving
  const hashedPassword = await bcrypt.hash(password, 10);
  db.run(
    `INSERT INTO users(username, email, password, security_question, security_answer, account_status) 
     VALUES(?, ?, ?, ?, ?, 'live')`,
    [username, email, hashedPassword, securityQuestion, securityAnswer],
    function (err) {
      if (err) return res.status(500).json({ error: err.message });
      res.json({
        id: this.lastID,
        username,
        email,
        password,
        securityQuestion,
        securityAnswer,
        account_status: "live",
      });
    }
  );
});

app.post("/login", (req, res) => {
  const { username, password, securityQuestion, securityAnswer } = req.body;

  db.get(
    `SELECT * FROM users WHERE username = ?`,
    [username],
    async (err, user) => {
      if (err) return res.status(500).json({ error: "Database error" });

      if (!user) {
        return res.status(401).json({ error: "❌ Username not found" });
      }

      // Check password
      const isPasswordMatch = await bcrypt.compare(password, user.password);
      if (!isPasswordMatch) {
        return res.status(401).json({ error: "❌ Incorrect password" });
      }

      // Check security question
      if (user.security_question !== securityQuestion) {
        return res
          .status(401)
          .json({ error: "❌ Security question does not match" });
      }

      // Check security answer
      if (securityAnswer !== user.security_answer) {
        return res.status(401).json({ error: "❌ Incorrect security answer" });
      }
      // ✅ If all checks pass
      res.json({
        message: "✅ User verified, proceed to OTP step",
        email: user.email,
        status: user.account_status,
      });
    }
  );
});

app.post("/blocked", (req, res) => {
  const { username, securityQuestion, securityAnswer } = req.body;
  db.get(
    `SELECT * FROM users WHERE username = ?`,
    [username],
    async (err, user) => {
      if (err) return res.status(500).json({ error: "Database error" });

      if (!user) {
        return res.status(401).json({ error: "❌ Username not found" });
      }
      // Check security question
      if (user.security_question !== securityQuestion) {
        return res
          .status(401)
          .json({ error: "❌ Security question does not match" });
      }

      // Check security answer
      if (securityAnswer !== user.security_answer) {
        return res.status(401).json({ error: "❌ Incorrect security answer" });
      }
      // ✅ If all checks pass
      res.json({
        message: "✅ User Account Unblocked",
      });
      db.run(
        `UPDATE users SET account_status = "live" WHERE username = ?`,
        [username],
        (err) => {
          if (err) {
            console.error("❌ Failed to update Account Status:", err.message);
          } else {
            console.log("✅ Account status updated successfully");
          }
        }
      );
    }
  );
});

// API: Get all users
app.get("/users", (req, res) => {
  db.all(`SELECT * FROM users`, [], (err, rows) => {
    if (err) return res.status(500).json({ error: err.message });
    res.json(rows);
  });
});

app.post("/userblock", (req, res) => {
  const { email } = req.body;

  db.get(`SELECT * FROM users WHERE email = ?`, [email], (err, user) => {
    if (err) {
      console.error("❌ Database error:", err.message);
      return res.status(500).json({ error: "Database error" });
    }

    if (!user) {
      return res.status(401).json({ error: "❌ User not found" });
    }

    db.run(
      `UPDATE users SET account_status = "blocked" WHERE email = ?`,
      [email],
      function (err) {
        if (err) {
          console.error("❌ Failed to update Account Status:", err.message);
          return res.status(500).json({ error: "Failed to block user" });
        }

        if (this.changes === 0) {
          // nothing updated
          return res.status(400).json({ error: "No account updated" });
        }

        console.log("✅ Account status updated successfully for:", email);
        return res.json({ success: true, message: "User blocked" });
      }
    );
  });
});

app.listen(3000, () =>
  console.log("🚀 Server running at http://localhost:3000")
);
