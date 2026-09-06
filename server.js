

import express from 'express';
import cors from 'cors';
import helmet from 'helmet';
import dotenv from 'dotenv';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import multer from 'multer';
import crypto from 'crypto';
import path from 'path';
import fs from 'fs/promises';
import { fileURLToPath } from 'url';
import { Low } from 'lowdb';
import { JSONFile } from 'lowdb/node';
import Razorpay from 'razorpay';

dotenv.config();

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PORT = Number(process.env.PORT || 3000);

if (!process.env.JWT_SECRET) {
  console.error('ERROR: JWT_SECRET is missing.');
  process.exit(1);
}

const JWT_SECRET = process.env.JWT_SECRET;

const DATA_DIR = path.join(__dirname, 'data');
const UPLOAD_DIR = path.join(__dirname, 'uploads');

await fs.mkdir(DATA_DIR, { recursive: true });
await fs.mkdir(UPLOAD_DIR, { recursive: true });

const EMPTY_DB = {
  users: [],
  professionals: [],
  services: [],
  projects: [],
  problems: [],
  messages: [],
  portfolio: [],
  payments: [],
  reviews: []
};

const adapter = new JSONFile(path.join(DATA_DIR, 'db.json'));
const db = new Low(adapter, EMPTY_DB);

await db.read();

if (!db.data) {
  db.data = structuredClone(EMPTY_DB);
  await db.write();
}

const save = async () => {
  await db.write();
};

const app = express();

app.use(
  helmet({
    contentSecurityPolicy: false
  })
);

app.use(
  cors({
    origin: process.env.FRONTEND_URL || true
  })
);

app.use(express.json({ limit: '2mb' }));
app.use(express.urlencoded({ extended: true }));

/*
====================================================
REALTIME SSE SYSTEM
====================================================
*/

const realtimeClients = new Map();

function sendSSE(client, event) {
  try {
    client.res.write(`data: ${JSON.stringify(event)}\n\n`);
  } catch {
    realtimeClients.delete(client.id);
  }
}

function sendToUser(userId, event) {
  if (!userId) return;

  for (const client of realtimeClients.values()) {
    if (client.userId === userId) {
      sendSSE(client, event);
    }
  }
}

function sendToUsers(userIds, event) {
  const ids = new Set(userIds.filter(Boolean));

  for (const client of realtimeClients.values()) {
    if (ids.has(client.userId)) {
      sendSSE(client, event);
    }
  }
}

function broadcastPublic(event) {
  for (const client of realtimeClients.values()) {
    sendSSE(client, event);
  }
}

function userIsOnline(userId) {
  for (const client of realtimeClients.values()) {
    if (client.userId === userId) {
      return true;
    }
  }

  return false;
}

/*
====================================================
AUTH
====================================================
*/

function tokenFor(user) {
  return jwt.sign(
    {
      id: user.id,
      email: user.email,
      role: user.role
    },
    JWT_SECRET,
    {
      expiresIn: '7d'
    }
  );
}

function verifyToken(token) {
  try {
    return jwt.verify(token, JWT_SECRET);
  } catch {
    return null;
  }
}

function auth(req, res, next) {
  const header = req.headers.authorization || '';

  const token = header.startsWith('Bearer ')
    ? header.slice(7)
    : null;

  if (!token) {
    return res.status(401).json({
      error: 'Authentication required'
    });
  }

  const user = verifyToken(token);

  if (!user) {
    return res.status(401).json({
      error: 'Invalid or expired session'
    });
  }

  req.user = user;
  next();
}

/*
====================================================
HELPERS
====================================================
*/

function id(prefix) {
  return `${prefix}_${crypto.randomUUID()}`;
}

function cleanUser(user) {
  const { passwordHash, ...safe } = user;
  return safe;
}

function findProjectForUser(projectId, userId) {
  return db.data.projects.find(
    p =>
      p.id === projectId &&
      (p.customerId === userId || p.professionalId === userId)
  );
}

/*
====================================================
STATIC FRONTEND
====================================================
*/

app.get('/', (req, res) => {
  res.sendFile(path.join(__dirname, 'index.html'));
});

app.get('/index.html', (req, res) => {
  res.sendFile(path.join(__dirname, 'index.html'));
});

/*
Only expose uploaded files.
Do NOT expose the entire project directory.
*/
app.use(
  '/uploads',
  express.static(UPLOAD_DIR)
);

/*
====================================================
HEALTH
====================================================
*/

app.get('/api/health', (req, res) => {
  res.json({
    ok: true,
    service: 'SkillConnect',
    realtime: true,
    connectedUsers: realtimeClients.size,
    time: new Date().toISOString()
  });
});

/*
====================================================
REALTIME CONNECTION
====================================================
*/

app.get('/api/realtime', (req, res) => {
  const token = String(req.query.token || '');
  const user = verifyToken(token);

  if (!user) {
    return res.status(401).json({
      error: 'Valid realtime token required'
    });
  }

  res.setHeader('Content-Type', 'text/event-stream');
  res.setHeader('Cache-Control', 'no-cache, no-transform');
  res.setHeader('Connection', 'keep-alive');
  res.setHeader('X-Accel-Buffering', 'no');

  if (res.flushHeaders) {
    res.flushHeaders();
  }

  const client = {
    id: crypto.randomUUID(),
    userId: user.id,
    res
  };

  realtimeClients.set(client.id, client);

  sendSSE(client, {
    type: 'realtime.connected',
    time: new Date().toISOString()
  });

  broadcastPublic({
    type: 'user.online',
    userId: user.id,
    time: new Date().toISOString()
  });

  const heartbeat = setInterval(() => {
    try {
      res.write(': heartbeat\n\n');
    } catch {
      clearInterval(heartbeat);
    }
  }, 25000);

  req.on('close', () => {
    clearInterval(heartbeat);

    realtimeClients.delete(client.id);

    if (!userIsOnline(user.id)) {
      broadcastPublic({
        type: 'user.offline',
        userId: user.id,
        time: new Date().toISOString()
      });
    }
  });
});

/*
====================================================
AUTH REGISTER
====================================================
*/

app.post('/api/auth/register', async (req, res, next) => {
  try {
    const {
      name,
      email,
      password,
      role = 'customer'
    } = req.body;

    if (!name || !email || !password) {
      return res.status(400).json({
        error: 'Name, email and password are required'
      });
    }

    if (String(password).length < 8) {
      return res.status(400).json({
        error: 'Password must be at least 8 characters'
      });
    }

    const normalized = String(email)
      .trim()
      .toLowerCase();

    if (
      db.data.users.some(
        user => user.email === normalized
      )
    ) {
      return res.status(409).json({
        error: 'An account with this email already exists'
      });
    }

    const safeRole = ['customer', 'professional'].includes(role)
      ? role
      : 'customer';

    const user = {
      id: id('usr'),
      name: String(name).trim(),
      email: normalized,
      passwordHash: await bcrypt.hash(password, 12),
      role: safeRole,
      createdAt: new Date().toISOString()
    };

    db.data.users.push(user);

    await save();

    res.status(201).json({
      token: tokenFor(user),
      user: cleanUser(user)
    });
  } catch (error) {
    next(error);
  }
});

/*
====================================================
AUTH LOGIN
====================================================
*/

app.post('/api/auth/login', async (req, res, next) => {
  try {
    const email = String(req.body.email || '')
      .trim()
      .toLowerCase();

    const password = String(req.body.password || '');

    const user = db.data.users.find(
      u => u.email === email
    );

    if (
      !user ||
      !(await bcrypt.compare(
        password,
        user.passwordHash
      ))
    ) {
      return res.status(401).json({
        error: 'Invalid email or password'
      });
    }

    res.json({
      token: tokenFor(user),
      user: cleanUser(user)
    });
  } catch (error) {
    next(error);
  }
});

/*
====================================================
CURRENT USER
====================================================
*/

app.get('/api/auth/me', auth, (req, res) => {
  const user = db.data.users.find(
    u => u.id === req.user.id
  );

  if (!user) {
    return res.status(404).json({
      error: 'User not found'
    });
  }

  res.json({
    user: cleanUser(user)
  });
});

/*
====================================================
PROFESSIONALS
====================================================
*/

app.get('/api/professionals', (req, res) => {
  const q = String(req.query.q || '')
    .trim()
    .toLowerCase();

  const category = String(req.query.category || '')
    .trim()
    .toLowerCase();

  let rows = db.data.professionals;

  if (q) {
    rows = rows.filter(p =>
      [
        p.name,
        p.profession,
        p.category,
        ...(p.skills || []),
        p.location
      ]
        .filter(Boolean)
        .join(' ')
        .toLowerCase()
        .includes(q)
    );
  }

  if (category) {
    rows = rows.filter(
      p =>
        String(p.category || '')
          .toLowerCase() === category
    );
  }

  res.json({
    professionals: rows
  });
});

app.post('/api/professionals', auth, async (req, res, next) => {
  try {
    if (
      !['professional', 'admin'].includes(
        req.user.role
      )
    ) {
      return res.status(403).json({
        error: 'Professional account required'
      });
    }

    const allowed = [
      'name',
      'profession',
      'category',
      'skills',
      'location',
      'bio',
      'rate',
      'photo'
    ];

    const p = {
      id: id('pro'),
      ownerId: req.user.id,
      role: 'professional',
      createdAt: new Date().toISOString()
    };

    for (const field of allowed) {
      if (req.body[field] !== undefined) {
        p[field] = req.body[field];
      }
    }

    db.data.professionals.push(p);

    await save();

    broadcastPublic({
      type: 'professional.created',
      professional: p,
      time: new Date().toISOString()
    });

    res.status(201).json({
      professional: p
    });
  } catch (error) {
    next(error);
  }
});

/*
====================================================
PROJECTS
====================================================
*/

app.post('/api/projects', auth, async (req, res, next) => {
  try {
    const {
      title,
      category,
      description,
      budget,
      deadline,
      professionalId
    } = req.body;

    if (!title || !description) {
      return res.status(400).json({
        error: 'Title and description are required'
      });
    }

    let professional = null;

    if (professionalId) {
      professional = db.data.professionals.find(
        p => p.id === professionalId
      );

      if (!professional) {
        return res.status(404).json({
          error: 'Professional not found'
        });
      }
    }

    const project = {
      id: id('SC'),
      customerId: req.user.id,
      professionalId:
        professional?.ownerId || null,
      title: String(title).trim(),
      category: category || 'Other',
      description: String(description).trim(),
      budget: Number(budget || 0),
      deadline: deadline || null,
      status: 'Request Sent',
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString()
    };

    db.data.projects.push(project);

    await save();

    sendToUsers(
      [
        project.customerId,
        project.professionalId
      ],
      {
        type: 'project.created',
        project,
        time: new Date().toISOString()
      }
    );

    res.status(201).json({
      project
    });
  } catch (error) {
    next(error);
  }
});

app.get('/api/projects', auth, (req, res) => {
  const projects = db.data.projects.filter(
    p =>
      p.customerId === req.user.id ||
      p.professionalId === req.user.id
  );

  res.json({
    projects
  });
});

app.patch('/api/projects/:id', auth, async (req, res, next) => {
  try {
    const project = findProjectForUser(
      req.params.id,
      req.user.id
    );

    if (!project) {
      return res.status(404).json({
        error: 'Project not found'
      });
    }

    const allowedStatuses = [
      'Request Sent',
      'Offer / Quote',
      'Payment',
      'Project Started',
      'In Progress',
      'Review',
      'Revision',
      'Completed',
      'Payment Completed'
    ];

    if (
      req.body.status &&
      !allowedStatuses.includes(req.body.status)
    ) {
      return res.status(400).json({
        error: 'Invalid project status'
      });
    }

    const allowedFields = [
      'status',
      'title',
      'description',
      'category',
      'budget',
      'deadline'
    ];

    for (const field of allowedFields) {
      if (req.body[field] !== undefined) {
        project[field] = req.body[field];
      }
    }

    project.updatedAt = new Date().toISOString();

    await save();

    sendToUsers(
      [
        project.customerId,
        project.professionalId
      ],
      {
        type: 'project.updated',
        project,
        time: new Date().toISOString()
      }
    );

    res.json({
      project
    });
  } catch (error) {
    next(error);
  }
});

/*
====================================================
PROBLEMS / SUPPORT
====================================================
*/

app.post('/api/problems', auth, async (req, res, next) => {
  try {
    const {
      type,
      projectId,
      description
    } = req.body;

    if (!description) {
      return res.status(400).json({
        error: 'Description is required'
      });
    }

    const problem = {
      id: id('problem'),
      userId: req.user.id,
      type: type || 'Other',
      projectId: projectId || null,
      description: String(description).trim(),
      status: 'Open',
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString()
    };

    db.data.problems.push(problem);

    await save();

    sendToUser(req.user.id, {
      type: 'problem.created',
      problem,
      time: new Date().toISOString()
    });

    res.status(201).json({
      problem
    });
  } catch (error) {
    next(error);
  }
});

app.get('/api/problems', auth, (req, res) => {
  res.json({
    problems: db.data.problems.filter(
      p => p.userId === req.user.id
    )
  });
});

app.patch('/api/problems/:id', auth, async (req, res, next) => {
  try {
    const problem = db.data.problems.find(
      p =>
        p.id === req.params.id &&
        p.userId === req.user.id
    );

    if (!problem) {
      return res.status(404).json({
        error: 'Problem not found'
      });
    }

    const allowedStatuses = [
      'Open',
      'In Progress',
      'Resolved',
      'Closed'
    ];

    if (
      req.body.status &&
      !allowedStatuses.includes(req.body.status)
    ) {
      return res.status(400).json({
        error: 'Invalid status'
      });
    }

    if (req.body.status !== undefined) {
      problem.status = req.body.status;
    }

    if (req.body.description !== undefined) {
      problem.description = String(
        req.body.description
      ).trim();
    }

    problem.updatedAt = new Date().toISOString();

    await save();

    sendToUser(req.user.id, {
      type: 'problem.updated',
      problem,
      time: new Date().toISOString()
    });

    res.json({
      problem
    });
  } catch (error) {
    next(error);
  }
});

/*
====================================================
REALTIME MESSAGES
====================================================
*/

app.post('/api/messages', auth, async (req, res, next) => {
  try {
    const {
      projectId,
      text
    } = req.body;

    if (!projectId || !text) {
      return res.status(400).json({
        error: 'Project and message are required'
      });
    }

    const project = findProjectForUser(
      projectId,
      req.user.id
    );

    if (!project) {
      return res.status(403).json({
        error: 'Project access denied'
      });
    }

    const receiverId =
      project.customerId === req.user.id
        ? project.professionalId
        : project.customerId;

    const message = {
      id: id('msg'),
      projectId,
      fromUserId: req.user.id,
      toUserId: receiverId || null,
      text: String(text).trim(),
      createdAt: new Date().toISOString()
    };

    db.data.messages.push(message);

    await save();

    sendToUsers(
      [
        req.user.id,
        receiverId
      ],
      {
        type: 'message.created',
        message,
        projectId,
        time: new Date().toISOString()
      }
    );

    res.status(201).json({
      message
    });
  } catch (error) {
    next(error);
  }
});

app.get('/api/messages/:projectId', auth, (req, res) => {
  const project = findProjectForUser(
    req.params.projectId,
    req.user.id
  );

  if (!project) {
    return res.status(403).json({
      error: 'Project access denied'
    });
  }

  res.json({
    messages: db.data.messages.filter(
      message =>
        message.projectId === project.id
    )
  });
});

/*
====================================================
UPLOADS
====================================================
*/

const upload = multer({
  dest: UPLOAD_DIR,

  limits: {
    fileSize: 50 * 1024 * 1024
  },

  fileFilter: (req, file, cb) => {
    const allowed = [
      'image/',
      'video/',
      'audio/',
      'application/pdf',
      'text/'
    ];

    const valid = allowed.some(
      prefix =>
        file.mimetype &&
        file.mimetype.startsWith(prefix)
    );

    cb(null, valid);
  }
});

app.post(
  '/api/uploads',
  auth,
  upload.single('file'),
  async (req, res) => {
    if (!req.file) {
      return res.status(400).json({
        error: 'No valid file uploaded'
      });
    }

    const file = {
      name: req.file.originalname,
      url: `/uploads/${req.file.filename}`,
      mime: req.file.mimetype,
      size: req.file.size
    };

    sendToUser(req.user.id, {
      type: 'upload.completed',
      file,
      time: new Date().toISOString()
    });

    res.status(201).json({
      file
    });
  }
);

/*
====================================================
RAZORPAY ORDER
====================================================
*/

app.post('/api/payments/order', auth, async (req, res, next) => {
  try {
    if (
      !process.env.RZP_KEY_ID ||
      !process.env.RZP_KEY_SECRET
    ) {
      return res.status(503).json({
        error:
          'Online payments are not configured. Add Razorpay credentials to .env.'
      });
    }

    const project = req.body.projectId
      ? findProjectForUser(
          req.body.projectId,
          req.user.id
        )
      : null;

    if (req.body.projectId && !project) {
      return res.status(403).json({
        error: 'Project access denied'
      });
    }

    const amount = Number(req.body.amount);

    if (
      !Number.isInteger(amount) ||
      amount < 100
    ) {
      return res.status(400).json({
        error:
          'Amount must be at least ₹1.00 and supplied in paise'
      });
    }

    const razorpay = new Razorpay({
      key_id: process.env.RZP_KEY_ID,
      key_secret: process.env.RZP_KEY_SECRET
    });

    const receipt = id('receipt');

    const order =
      await razorpay.orders.create({
        amount,
        currency: 'INR',
        receipt,
        notes: {
          customerId: req.user.id,
          projectId:
            req.body.projectId || ''
        }
      });

    const payment = {
      id: id('pay'),
      provider: 'razorpay',
      orderId: order.id,
      customerId: req.user.id,
      projectId:
        req.body.projectId || null,
      amount,
      currency: 'INR',
      status: 'created',
      createdAt: new Date().toISOStrin