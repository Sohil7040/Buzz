// server.js
const express = require('express');
const bodyParser = require('body-parser');
const cookieParser = require('cookie-parser');
const cors = require('cors');
const mongoose = require('mongoose'); // MongoDB ODM
const bcrypt = require('bcryptjs'); // For password hashing
const session = require('express-session'); // Session management
const MongoStore = require('connect-mongo'); // To store sessions in MongoDB

const app = express();
const PORT = process.env.PORT || 5000;
const MONGODB_URI = 'mongodb://localhost:27017/devcircle_db'; // Your MongoDB URI
const SESSION_SECRET = 'your_super_secret_session_key'; // CHANGE THIS IN PRODUCTION!

// --- MongoDB Connection ---
mongoose.connect(MONGODB_URI)
  .then(() => console.log('MongoDB Connected'))
  .catch(err => console.error('MongoDB connection error:', err));

// --- Mongoose Schemas and Models ---

// User Schema
const UserSchema = new mongoose.Schema({
  username: { type: String, required: true, unique: true },
  email: { type: String, required: true, unique: true },
  password: { type: String, required: true },
  createdAt: { type: Date, default: Date.now }
});

// Hash password before saving
UserSchema.pre('save', async function(next) {
  if (this.isModified('password')) {
    const salt = await bcrypt.genSalt(10);
    this.password = await bcrypt.hash(this.password, salt);
  }
  next();
});

// Method to compare passwords
UserSchema.methods.comparePassword = function(candidatePassword) {
  return bcrypt.compare(candidatePassword, this.password);
};

const User = mongoose.model('User', UserSchema);

// Post Schema
const PostSchema = new mongoose.Schema({
  userId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
  username: { type: String, required: true },
  avatar: { type: String, default: 'https://placehold.co/40x40' },
  skills: [{ type: String }], // Array of strings for skills
  content: { type: String, required: true },
  timestamp: { type: Date, default: Date.now },
  likes: { type: Number, default: 0 },
  comments: { type: Number, default: 0 },
  shares: { type: Number, default: 0 },
  media: [{ type: Object }] // Array of objects for media (e.g., { type: 'image', url: '...' })
});

const Post = mongoose.model('Post', PostSchema);

// Issue Schema
const IssueSchema = new mongoose.Schema({
  userId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
  username: { type: String, required: true },
  avatar: { type: String, default: 'https://placehold.co/40x40' },
  title: { type: String, required: true },
  description: { type: String, required: true },
  category: { type: String, enum: ['Bug', 'Feature', 'Question'], default: 'Bug' },
  status: { type: String, enum: ['Open', 'In Progress', 'Closed'], default: 'Open' },
  tags: [{ type: String }], // Array of strings for tags
  createdAt: { type: Date, default: Date.now },
  comments: { type: Number, default: 0 },
  assignees: [{ type: String }], // Array of strings for assignees (e.g., usernames)
  likes: { type: Number, default: 0 },
  media: [{ type: Object }] // Array of objects for media
});

const Issue = mongoose.model('Issue', IssueSchema);

// --- Middleware ---
app.use(bodyParser.json());
app.use(cookieParser());

// Session middleware configuration
app.use(session({
  secret: SESSION_SECRET,
  resave: false, // Don't save session if unmodified
  saveUninitialized: false, // Don't create session until something stored
  store: MongoStore.create({
    mongoUrl: MONGODB_URI,
    collectionName: 'sessions', // Name of the collection to store sessions
    ttl: 1 * 60 * 60 // Session TTL (Time To Live) in seconds, 1 hour
  }),
  cookie: {
    maxAge: 1 * 60 * 60 * 1000, // 1 hour in milliseconds
    httpOnly: true, // Prevents client-side JS from accessing the cookie
    secure: process.env.NODE_ENV === 'production', // Use secure cookies in production (HTTPS)
    sameSite: 'Lax' // Protects against CSRF attacks
  }
}));

// CORS configuration - IMPORTANT: Adjust origin to your React app's URL
app.use(cors({
  origin: 'http://localhost:5173', // Your React app's development server URL
  credentials: true // Allow cookies to be sent with requests
}));

// --- Authentication Routes ---

// User Registration (Signup)
app.post('/api/signup', async (req, res) => {
  const { username, email, password } = req.body;

  if (!username || !email || !password) {
    return res.status(400).json({ message: 'Please enter all fields.' });
  }

  try {
    let user = await User.findOne({ email });
    if (user) {
      return res.status(409).json({ message: 'User with that email already exists.' });
    }

    user = await User.findOne({ username });
    if (user) {
      return res.status(409).json({ message: 'Username is already taken.' });
    }

    user = new User({ username, email, password });
    await user.save();

    console.log('New user registered:', user.username);
    res.status(201).json({ message: 'Registration successful! Please log in.' });
  } catch (error) {
    console.error('Signup error:', error);
    res.status(500).json({ message: 'Server error during registration.' });
  }
});

// User Login
app.post('/api/login', async (req, res) => {
  const { email, password } = req.body;

  if (!email || !password) {
    return res.status(400).json({ message: 'Please enter all fields.' });
  }

  try {
    const user = await User.findOne({ email });
    if (!user) {
      return res.status(400).json({ message: 'Invalid credentials.' });
    }

    const isMatch = await user.comparePassword(password);
    if (!isMatch) {
      return res.status(400).json({ message: 'Invalid credentials.' });
    }

    // Store user info in session
    req.session.user = {
      id: user._id, // MongoDB's default ID field
      username: user.username,
      email: user.email
    };

    console.log('User logged in:', user.username);
    res.status(200).json({ message: 'Login successful', user: req.session.user });
  } catch (error) {
    console.error('Login error:', error);
    res.status(500).json({ message: 'Server error during login.' });
  }
});

// User Logout
app.post('/api/logout', (req, res) => {
  req.session.destroy(err => {
    if (err) {
      console.error('Logout error:', err);
      return res.status(500).json({ message: 'Could not log out, server error.' });
    }
    res.clearCookie('connect.sid'); // Clear the session cookie
    console.log('User logged out.');
    res.status(200).json({ message: 'Logged out successfully.' });
  });
});

// Middleware to check if user is authenticated via session
const isAuthenticated = (req, res, next) => {
  if (req.session && req.session.user) {
    req.user = req.session.user; // Attach user info to req.user
    next();
  } else {
    res.status(401).json({ message: 'Unauthorized: No active session.' });
  }
};

// Get Current User (Protected Route)
app.get('/api/user', isAuthenticated, (req, res) => {
  res.status(200).json({ user: req.user });
});

// --- Posts API Routes ---

// Get all posts
app.get('/api/posts', isAuthenticated, async (req, res) => {
  try {
    const posts = await Post.find().sort({ timestamp: -1 }); // Sort by newest first
    res.status(200).json(posts);
  } catch (error) {
    console.error('Error fetching posts:', error);
    res.status(500).json({ message: 'Server error fetching posts.' });
  }
});

// Create a new post
app.post('/api/posts', isAuthenticated, async (req, res) => {
  const { content, media } = req.body; // Expect content and optional media from frontend
  const { id, username } = req.user; // Get user info from session
  const userAvatar = 'https://placehold.co/40x40'; // Default avatar for now

  console.log('Received new post request:');
  console.log('  User:', { id, username });
  console.log('  Content:', content);
  console.log('  Media:', media);

  if (!content) {
    console.error('Validation Error: Post content cannot be empty.');
    return res.status(400).json({ message: 'Post content cannot be empty.' });
  }

  try {
    const newPost = new Post({
      userId: id, // Use the MongoDB _id from the session
      username,
      avatar: userAvatar, // Use the default avatar
      content,
      media: media || [],
      timestamp: new Date(), // Server-side timestamp
      likes: 0,
      comments: 0,
      shares: 0
    });
    await newPost.save();
    console.log('Post saved successfully:', newPost);
    res.status(201).json({ message: 'Post created successfully!', post: newPost });
  } catch (error) {
    console.error('Error creating post:', error.message);
    // Log validation errors specifically
    if (error.name === 'ValidationError') {
      const errors = Object.keys(error.errors).map(key => error.errors[key].message);
      console.error('Mongoose Validation Errors:', errors);
      return res.status(400).json({ message: 'Validation failed: ' + errors.join(', ') });
    }
    res.status(500).json({ message: 'Server error creating post.' });
  }
});

// --- Issues API Routes ---

// Get all issues
app.get('/api/issues', isAuthenticated, async (req, res) => {
  try {
    const issues = await Issue.find().sort({ createdAt: -1 }); // Sort by newest first
    res.status(200).json(issues);
  } catch (error) {
    console.error('Error fetching issues:', error);
    res.status(500).json({ message: 'Server error fetching issues.' });
  }
});

// Create a new issue
app.post('/api/issues', isAuthenticated, async (req, res) => {
  const { title, description, category, tags, media } = req.body;
  const { id, username } = req.user; // Get user info from session
  const userAvatar = 'https://placehold.co/40x40'; // Default avatar for now

  console.log('Received new issue request:');
  console.log('  User:', { id, username });
  console.log('  Title:', title);
  console.log('  Description:', description);
  console.log('  Category:', category);
  console.log('  Tags:', tags);
  console.log('  Media:', media);

  if (!title || !description) {
    console.error('Validation Error: Issue title and description cannot be empty.');
    return res.status(400).json({ message: 'Issue title and description cannot be empty.' });
  }

  try {
    const newIssue = new Issue({
      userId: id, // Use the MongoDB _id from the session
      username,
      avatar: userAvatar, // Use the default avatar
      title,
      description,
      category: category || 'Bug',
      tags: tags || [],
      status: 'Open', // Default status
      createdAt: new Date(), // Server-side timestamp
      comments: 0,
      assignees: [],
      likes: 0,
      media: media || []
    });
    await newIssue.save();
    console.log('Issue saved successfully:', newIssue);
    res.status(201).json({ message: 'Issue created successfully!', issue: newIssue });
  } catch (error) {
    console.error('Error creating issue:', error.message);
    // Log validation errors specifically
    if (error.name === 'ValidationError') {
      const errors = Object.keys(error.errors).map(key => error.errors[key].message);
      console.error('Mongoose Validation Errors:', errors);
      return res.status(400).json({ message: 'Validation failed: ' + errors.join(', ') });
    }
    res.status(500).json({ message: 'Server error creating issue.' });
  }
});

// --- Start the server ---
app.listen(PORT, () => {
  console.log(`Server running on port ${PORT}`);
  console.log(`CORS enabled for: http://localhost:5173`);
});
