const express = require("express");
const bodyParser = require("body-parser");
const path = require("path");
const port = 3000;
const fetch = require("node-fetch");
const dotenv = require("dotenv");
const { auth } = require("express-oauth2-jwt-bearer");

dotenv.config();

const app = express();
app.use(bodyParser.json());
app.use(bodyParser.urlencoded({ extended: true }));

const AUTH_DOMAIN = process.env.AUTH_DOMAIN;
const CLIENT_ID = process.env.CLIENT_ID;
const CLIENT_SECRET = process.env.CLIENT_SECRET;
const AUDIENCE = process.env.AUDIENCE;
const SESSION_KEY = "Authorization";

const checkJwt = auth({
  audience: AUDIENCE,
  issuerBaseURL: `https://${AUTH_DOMAIN}/`,
});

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

  res.sendFile(path.join(__dirname, "index.html"));
});

app.get("/callback", async (req, res) => {
  const code = req.query.code;
  const tokenRes = await fetch(`https://${AUTH_DOMAIN}/oauth/token`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      grant_type: "authorization_code",
      client_id: process.env.CLIENT_ID,
      client_secret: process.env.CLIENT_SECRET,
      code,
      redirect_uri: "http://localhost:3000/callback",
    }),
  });
  const tokens = await tokenRes.json();

  res.send(`
    <script>
      sessionStorage.setItem('session', JSON.stringify(${JSON.stringify(
        tokens
      )}));
      window.location.href = '/';
    </script>
  `);
});

app.get("/logout", async (req, res) => {
  const returnTo = encodeURIComponent("http://localhost:3000");

  res.redirect(
    `https://${AUTH_DOMAIN}/v2/logout?client_id=${CLIENT_ID}&returnTo=${returnTo}`
  );
});

app.get("/login", async (req, res) => {
  const params = new URLSearchParams({
    client_id: process.env.CLIENT_ID,
    redirect_uri: "http://localhost:3000/callback",
    response_type: "code",
    response_mode: "query",
    scope: "openid profile email offline_access",
    audience: AUDIENCE,
  });

  res.redirect(`https://${AUTH_DOMAIN}/authorize?${params.toString()}`);
});

app.post("/api/refresh", async (req, res) => {
  const { refresh_token } = req.body;

  try {
    const response = await fetch(`https://${AUTH_DOMAIN}/oauth/token`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        grant_type: "refresh_token",
        client_id: CLIENT_ID,
        client_secret: CLIENT_SECRET,
        refresh_token,
      }),
    });

    if (!response.ok) {
      return res.status(401).json({ error: "Invalid refresh token" });
    }

    const data = await response.json();
    data.expires_at = Date.now() + data.expires_in * 1000;
    return res.json(data);
  } catch (err) {
    console.error(err);
    res.status(500).send("Server error");
  }
});

app.get("/protected", checkJwt, (req, res) => {
  res.json({
    message: "Access granted to protected route",
    user: req.auth,
  });
});

app.listen(port, () => {
  console.log(`Example app listening on port ${port}`);
});
