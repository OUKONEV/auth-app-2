// app.js — our main server file

const express = require('express');
const session = require('express-session');
const passport = require('passport');
const LocalStrategy = require('passport-local').Strategy;
const bcrypt = require('bcryptjs');

const app = express();

const users = [];

app.use(express.urlencoded({ extended: false }));

app.use(session({
  secret: 'my-secret-key',
  resave: false,
  saveUninitialized: false
}));

app.use(passport.initialize());
app.use(passport.session());

passport.use(new LocalStrategy(
  { usernameField: 'email' },
  async (email, password, done) => {
    const user = users.find(u => u.email === email);
    if (!user) {
      return done(null, false, { message: 'No account found with that email.' });
    }
    const isMatch = await bcrypt.compare(password, user.password);
    if (!isMatch) {
      return done(null, false, { message: 'Wrong password.' });
    }
    return done(null, user);
  }
));

passport.serializeUser((user, done) => done(null, user.id));
passport.deserializeUser((id, done) => {
  const user = users.find(u => u.id === id);
  done(null, user);
});

function isLoggedIn(req, res, next) {
  if (req.isAuthenticated()) {
    return next();
  }
  res.redirect('/login');
}

// ─── ROUTES ──────────────────────────────────────────────────────

app.get('/', (req, res) => {
  res.send(`
    <h1>Welcome!</h1>
    <a href="/register">Register</a> | 
    <a href="/login">Login</a> | 
    <a href="/dashboard">My Dashboard</a>
  `);
});

app.get('/register', (req, res) => {
  res.send(`
    <h1>Create an Account</h1>
    <form method="POST" action="/register">
      <label>Email: <input type="email" name="email" required /></label><br/><br/>
      <label>Password: <input type="password" name="password" required /></label><br/><br/>
      <button type="submit">Register</button>
    </form>
  `);
});

app.post('/register', async (req, res) => {
  const { email, password } = req.body;

  const exists = users.find(u => u.email === email);
  if (exists) {
    return res.send('That email is already registered. <a href="/login">Login instead</a>');
  }

  const hashedPassword = await bcrypt.hash(password, 10);

  const newUser = {
    id: Date.now().toString(),
    email: email,
    password: hashedPassword,
    role: 'user'
  };
  users.push(newUser);

  console.log('New user registered:', email);
  res.redirect('/login');
});

app.get('/login', (req, res) => {
  res.send(`
    <h1>Login</h1>
    <form method="POST" action="/login">
      <label>Email: <input type="email" name="email" required /></label><br/><br/>
      <label>Password: <input type="password" name="password" required /></label><br/><br/>
      <button type="submit">Login</button>
    </form>
    <a href="/register">No account? Register here</a>
  `);
});

app.post('/login',
  passport.authenticate('local', {
    successRedirect: '/dashboard',
    failureRedirect: '/login'
  })
);

app.get('/dashboard', isLoggedIn, (req, res) => {
  res.send(`
    <h1>Welcome back, ${req.user.email}!</h1>
    <p>Your role is: <strong>${req.user.role}</strong></p>
    <p>You are successfully authenticated.</p>
    <a href="/make-admin">Make me an admin (for testing)</a> |
    <a href="/admin">Admin Panel</a> |
    <a href="/logout">Logout</a>
  `);
});

app.get('/logout', (req, res) => {
  req.logout(() => {
    res.redirect('/');
  });
});

app.get('/admin', isLoggedIn, (req, res) => {
  if (req.user.role !== 'admin') {
    return res.status(403).send(`
      <h1>403 — Forbidden</h1>
      <p>You are logged in as <strong>${req.user.email}</strong>, 
      but you need admin access to see this page.</p>
      <a href="/dashboard">Go back</a>
    `);
  }

  res.send(`
    <h1>Admin Panel</h1>
    <p>Welcome, admin! You have full access.</p>
    <ul>
      <li>Total users registered: ${users.length}</li>
      <li>User emails: ${users.map(u => u.email).join(', ')}</li>
    </ul>
    <a href="/dashboard">Go back</a>
  `);
});

// ─── MAKE ADMIN (testing only) ───────────────────────────────────
app.get('/make-admin', isLoggedIn, (req, res) => {
  req.user.role = 'admin';
  res.send(`
    <h1>Done!</h1>
    <p><strong>${req.user.email}</strong> is now an admin.</p>
    <a href="/admin">Go to Admin Panel</a> |
    <a href="/dashboard">Go to Dashboard</a>
  `);
});

// ─── START SERVER ────────────────────────────────────────────────
const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
  console.log(`Server running on port ${PORT}`);
});