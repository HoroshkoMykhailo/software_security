const express = require("express");
const bodyParser = require("body-parser");
const path = require("path");
const port = 3000;
const fetch = require("node-fetch");
const dotenv = require("dotenv");
dotenv.config();

const app = express();
app.use(bodyParser.json());
app.use(bodyParser.urlencoded({ extended: true }));

const AUTH_DOMAIN = process.env.AUTH_DOMAIN;
const CLIENT_ID = process.env.CLIENT_ID;
const CLIENT_SECRET = process.env.CLIENT_SECRET;
const SESSION_KEY = "Authorization";

app.use(async (req, res, next) => {
  const token = req.get(SESSION_KEY);

  if (!token) {
    req.user = null;
    return next();
  }

  try {
    const response = await fetch(`https://${AUTH_DOMAIN}/userinfo`, {
      headers: { Authorization: `Bearer ${token}` },
    });

    if (!response.ok) {
      req.user = null;
      return next();
    }

    req.user = await response.json();
  } catch (e) {
    req.user = null;
  }

  next();
});

app.get("/", (req, res) => {
  if (req.user) {
    return res.json({
      username: req.user.nickname,
      email: req.user.email,
      logout: "http://localhost:3000/logout",
    });
  }
  res.sendFile(path.join(__dirname + "/index.html"));
});

app.get("/logout", (req, res) => {
  res.redirect("/");
});

app.post("/api/login", async (req, res) => {
  const { login, password } = req.body;

  try {
    const response = await fetch(`https://${AUTH_DOMAIN}/oauth/token`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        grant_type: "password",
        username: login,
        password: password,
        client_id: CLIENT_ID,
        client_secret: CLIENT_SECRET,
        scope: "openid profile email",
      }),
    });

    if (!response.ok) {
      return res.status(401).json({ error: "Invalid credentials" });
    }

    const data = await response.json();
    return res.json(data);
  } catch (err) {
    console.error(err);
    res.status(500).send("Server error");
  }
});

app.listen(port, () => {
  console.log(`Example app listening on port ${port}`);
});
