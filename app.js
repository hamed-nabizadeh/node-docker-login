const express = require("express");
const session = require("express-session");
const bcrypt = require("bcrypt");
const db = require("./db");

const app = express();

app.set("view engine", "ejs");
app.use(express.urlencoded({ extended: true }));
app.use(express.static("public"));

// Session
app.use(
  session({
    secret: "secret_key",
    resave: false,
    saveUninitialized: false,
  })
);

// Home (feed)
app.get("/", async (req, res) => {
  if (!req.session.user) return res.redirect("/login");

  const posts = await db.query(`
    SELECT posts.*, users.username, users.avatar
    FROM posts
    JOIN users ON posts.user_id = users.id
    ORDER BY posts.created_at DESC
  `);

  res.render("home", {
    user: req.session.user,
    posts: posts.rows,
  });
});

// Register page
app.get("/register", (req, res) => {
  res.render("register");
});

// Register action
app.post("/register", async (req, res) => {
  const { name, username, email, password } = req.body;

  const hashed = await bcrypt.hash(password, 10);

  await db.query(
    "INSERT INTO users (name, username, email, password) VALUES ($1, $2, $3, $4)",
    [name, username, email, hashed]
  );

  res.redirect("/login");
});

// Login page
app.get("/login", (req, res) => {
  res.render("login");
});

// Login action
app.post("/login", async (req, res) => {
  const { identifier, password } = req.body;

  const result = await db.query(
    "SELECT * FROM users WHERE email=$1 OR username=$1",
    [identifier]
  );

  const user = result.rows[0];

  if (user && (await bcrypt.compare(password, user.password))) {
    req.session.user = user;
    res.redirect("/");
  } else {
    res.send("Invalid credentials");
  }
});

// Settings page
app.get("/settings", (req, res) => {
  if (!req.session.user) return res.redirect("/login");
  res.render("settings", { user: req.session.user });
});

// Update profile
app.post("/settings", async (req, res) => {
  const { name, username, email, avatar } = req.body;

  const result = await db.query(
    `UPDATE users
     SET name=$1, username=$2, email=$3, avatar=$4
     WHERE id=$5
     RETURNING *`,
    [name, username, email, avatar, req.session.user.id]
  );

  req.session.user = result.rows[0];
  res.redirect("/settings");
});

// Create post
app.post("/post", async (req, res) => {
  const { content, image } = req.body;

  if (!req.session.user) return res.redirect("/login");

  await db.query(
    "INSERT INTO posts (user_id, content, image) VALUES ($1, $2, $3)",
    [req.session.user.id, content, image]
  );

  res.redirect("/");
});

// Logout
app.get("/logout", (req, res) => {
  req.session.destroy(() => {
    res.redirect("/login");
  });
});

app.listen(3000, () => {
  console.log("Server running on port 3000");
});