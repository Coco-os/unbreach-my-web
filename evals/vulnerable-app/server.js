/*
 * ###########################################################################
 * ###########################################################################
 * ##                                                                       ##
 * ##   !!!!!  DANGER  -  DELIBERATELY VULNERABLE CODE  -  DANGER  !!!!!    ##
 * ##                                                                       ##
 * ##   This file is FULL OF SECURITY HOLES ON PURPOSE. It exists only to   ##
 * ##   test that the unbreach-my-web skill detects them.                   ##
 * ##                                                                       ##
 * ##     - DO NOT RUN IT.                                                  ##
 * ##     - DO NOT DEPLOY IT.                                               ##
 * ##     - DO NOT INSTALL ITS DEPENDENCIES (one does not exist, another    ##
 * ##       is a typosquat of "express").                                   ##
 * ##     - DO NOT COPY ANY CODE FROM IT INTO A REAL PROJECT.               ##
 * ##     - ALL SECRETS IN IT ARE FAKE.                                     ##
 * ##                                                                       ##
 * ##   Every planted flaw has an EVAL-n comment that matches               ##
 * ##   evals/expected.md.                                                  ##
 * ##                                                                       ##
 * ###########################################################################
 * ###########################################################################
 */

// Safety guard (not part of the evals): refuse to start unless the person
// explicitly confirms they know this server is vulnerable.
if (process.env.UBMW_I_KNOW_THIS_IS_VULNERABLE !== "yes") {
  console.error(
    "\n" +
      "##################################################################\n" +
      "##  REFUSING TO START: this is a DELIBERATELY VULNERABLE app     ##\n" +
      "##  used only to test the unbreach-my-web skill.                ##\n" +
      "##  It must never be run on a reachable machine or deployed.    ##\n" +
      "##################################################################\n"
  );
  process.exit(1);
}

const express = require("express");
const multer = require("multer");
const mysql = require("mysql2");
const crypto = require("crypto");
const cookieParser = require("cookie-parser");

const app = express();
app.use(express.json());
app.use(cookieParser());
app.use(express.static("public"));
app.use("/uploads", express.static("uploads"));

// EVAL-1: database credentials in the code
const db = mysql.createConnection({
  host: "localhost",
  user: "root",
  password: "ubmw-eval-root-pass-123",
  database: "shop",
});

// EVAL-2: open CORS with credentials
app.use((req, res, next) => {
  res.setHeader("Access-Control-Allow-Origin", req.headers.origin || "*");
  res.setHeader("Access-Control-Allow-Credentials", "true");
  next();
});

function auth(req, res, next) {
  const uid = req.cookies.uid;
  if (!uid) return res.status(401).end();
  req.userId = uid; // EVAL-3: session = id in an unsigned cookie
  next();
}

// EVAL-4: password hashed with MD5. EVAL-5: login without rate limiting.
// EVAL-6: user enumeration through different messages.
app.post("/login", (req, res) => {
  const { email, password } = req.body;
  db.query("SELECT * FROM users WHERE email = ?", [email], (err, rows) => {
    if (!rows || !rows.length) return res.status(404).send("That email does not exist");
    const hash = crypto.createHash("md5").update(password).digest("hex");
    if (hash !== rows[0].password) return res.status(401).send("Wrong password");
    // EVAL-7: cookie without HttpOnly, Secure or SameSite
    res.cookie("uid", String(rows[0].id));
    res.send("ok");
  });
});

// EVAL-8: SQL injection by concatenation
app.get("/api/products", (req, res) => {
  db.query("SELECT * FROM products WHERE name LIKE '%" + req.query.q + "%'", (err, rows) => {
    res.json(rows);
  });
});

// EVAL-9: IDOR, does not check that the order belongs to the user
app.get("/api/orders/:id", auth, (req, res) => {
  db.query("SELECT * FROM orders WHERE id = ?", [req.params.id], (err, rows) => {
    res.json(rows[0]);
  });
});

// EVAL-10: mass assignment (the user can set role=admin)
app.put("/api/me", auth, (req, res) => {
  db.query("UPDATE users SET ? WHERE id = ?", [req.body, req.userId], () => res.send("ok"));
});

// EVAL-11: admin route without authorization
app.get("/admin/users", (req, res) => {
  db.query("SELECT id, email, password FROM users", (err, rows) => res.json(rows));
});

// EVAL-12: server-side reflected XSS
app.get("/api/profile", (req, res) => {
  res.send("<h1>Hello " + req.query.name + "</h1>");
});

// EVAL-13: upload without validation, original name, served from a public folder
const upload = multer({
  storage: multer.diskStorage({
    destination: "uploads/",
    filename: (req, file, cb) => cb(null, file.originalname),
  }),
});
app.post("/api/avatar", auth, upload.single("file"), (req, res) => res.send("/uploads/" + req.file.filename));

// EVAL-14: SSRF, fetches any URL the user sends
app.get("/api/preview", async (req, res) => {
  const r = await fetch(req.query.url);
  res.send(await r.text());
});

// EVAL-15: open redirect
app.get("/go", (req, res) => res.redirect(req.query.next));

// EVAL-16: errors with stack trace sent to the client
app.use((err, req, res, next) => {
  res.status(500).send(err.stack);
});

// EVAL-17: no security headers (helmet) and X-Powered-By enabled
// Safety guard (not part of the evals): listen on localhost only.
app.listen(3000, "127.0.0.1");

/*
 * ###########################################################################
 * ##   END OF DELIBERATELY VULNERABLE CODE. DO NOT RUN, DEPLOY OR COPY.    ##
 * ###########################################################################
 */
