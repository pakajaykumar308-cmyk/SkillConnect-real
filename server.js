import express from 'express';
import cors from 'cors';
import helmet from 'helmet';
import dotenv from 'dotenv';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import multer from 'multer';
import crypto from 'crypto';
import path from 'path';
import fs from 'fs';
import { fileURLToPath } from 'url';
import { Low } from 'lowdb';
import { JSONFile } from 'lowdb/node';
import Razorpay from 'razorpay';

dotenv.config();

/* =========================================================
   BASIC SETUP
========================================================= */

const __dirname = path.dirname(fileURLToPath(import.meta.url));

const PORT = Number(process.env.PORT || 3000);

if (!process.env.JWT_SECRET) {
  console.error('ERROR: JWT_SECRET is missing.');
  console.error('Create a .env file and add a strong JWT_SECRET.');
  process.exit(1);
}

const JWT_SECRET = process.env.JWT_SECRET;

/* =========================================================
   DIRECTORIES
========================================================= */

const DATA_DIR = path.join(__dirname, 'data');
const UPLOAD_DIR = path.join(__dirname, 'uploads');

fs.mkdirSync(DATA_DIR, { recursive: true });
fs.mkdirSync(UPLOAD_DIR, { recursive: true });

/* =========================================================
   DATABASE
========================================================= */

const emptyDatabase = {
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

const dbFile = path.join(DATA_DIR, 'db.json');
const adapter = new JSONFile(dbFile);
const db = new Low(adapter, emptyDatabase);

await db.read();

if (!db.data) {
  db.data = { ...emptyDatabase };
}

for (const key of Object.keys(emptyDatabase)) {
  if (!Array.isArray(db.data[key])) {
    db.data[key] = [];
  }
}

await db.write();

const save = async () => {
  await db.write();
};

/* =========================================================
   EXPRESS
========================================================= */

const app = express();

app.disable('x-powered-by');

app.use(
  helmet({
    contentSecurityPolicy: false
  })
);

app.use(
  cors({
    origin: true,
    credentials: true
  })
);

app.use(express.json({ limit: '2mb' }));
app.use(express.urlencoded({ extended: true }));

/* =========================================================
   ID GENERATOR
========================================================= */

function createId(prefix) {
  return `${prefix}_${crypto.randomUUID()}`;
}

/* =========================================================
   USER HELPERS
========================================================= */

function cleanUser(user) {
  if (!user) return null;

  const {
    passwordHash,
    ...safeUser
  } = user;

  return safeUser;
}

/* =========================================================
   JWT
========================================================= */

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
  return jwt.verify(token, JWT_SECRET);
}

/* =========================================================
   AUTH MIDDLEWARE
========================================================= */

function auth(req, res, next) {
  const header = req.headers.authorization || '';

  if (!header.startsWith('Bearer ')) {
    return res.status(401).json({
      error: 'Authentication required'
    });
  }

  const token = header.slice(7);

  try {
    req.user = verifyToken(token);
    next();
  } catch {
    return res.status(401).json({
      error: 'Invalid or expired session'
    });
  }
}

/*
  SSE cannot normally send a custom Authorization header
  with EventSource.

  Therefore realtime connections use:

  /api/realtime?token=YOUR_JWT
*/

function authenticateRealtime(req, res, next) {
  const token = String(req.query.token || '');

  if (!token) {
    return res.status(401).json({
      error: 'Realtime authentication required'
    });
  }

  try {
    req.user = verifyToken(token);
    next();
  } catch {
    return res.status(401).json({
      error: 'Invalid or expired realtime session'
    });
  }
}

/* =========================================================
   REALTIME SSE
========================================================= */

const realtimeClients = new Map();

function addRealtimeClient(userId, res) {
  if (!realtimeClients.has(userId)) {
    realtimeClients.set(userId, new Set());
  }

  realtimeClients.get(userId).add(res);
}

function removeRealtimeClient(userId, res) {
  const clients = realtimeClients.get(userId);

  if (!clients) return;

  clients.delete(res);

  if (clients.size === 0) {
    realtimeClients.delete(userId);
  }
}

function sendSSE(res, event, data) {
  try {
    res.write(`event: ${event}\n`);
    res.write(`data: ${JSON.stringify(data)}\n\n`);
  } catch {
    // Client disconnected.
  }
}

function sendToUser(userId, event, data) {
  if (!userId) return;

  const clients = realtimeClients.get(userId);

  if (!clients) return;

  for (const client of clients) {
    sendSSE(client, event, data);
  }
}

function broadcast(event, data) {
  for (const clients of realtimeClients.values()) {
    for (const client of clients) {
      sendSSE(client, event, data);
    }
  }
}

/*
  Send a realtime event to both sides of a project.
*/

function broadcastProject(project, event, data) {
  if (!project) return;

  sendToUser(project.customerId, event, data);

  if (project.professionalId) {
    sendToUser(project.professionalId, event, data);
  }
}

/* =========================================================
   REALTIME ENDPOINT
========================================================= */

app.get('/api/realtime', authenticateRealtime, (req, res) => {
  const userId = req.user.id;

  res.status(200);

  res.setHeader('Content-Type', 'text/event-stream');
  res.setHeader('Cache-Control', 'no-cache, no-transform');
  res.setHeader('Connection', 'keep-alive');
  res.setHeader('X-Accel-Buffering', 'no');

  if (res.flushHeaders) {
    res.flushHeaders();
  }

  addRealtimeClient(userId, res);

  sendSSE(res, 'connected', {
    ok: true,
    userId,
    time: new Date().toISOString()
  });

  const heartbeat = setInterval(() => {
    try {
      res.write(`: heartbeat ${Date.now()}\n\n`);
    } catch {
      clearInterval(heartbeat);
    }
  }, 25000);

  req.on('close', () => {
    clearInterval(heartbeat);
    removeRealtimeClient(userId, res);
  });
});

/* =========================================================
   HEALTH
========================================================= */

app.get('/api/health', (req, res) => {
  res.json({
    ok: true,
    service: 'SkillConnect',
    realtime: true,
    connectedUsers: realtimeClients.size,
    time: new Date().toISOString()
  });
});

/* =========================================================
   AUTH - REGISTER
========================================================= */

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

    const cleanName = String(name).trim();
    const normalizedEmail = String(email).trim().toLowerCase();

    if (cleanName.length < 2) {
      return res.status(400).json({
        error: 'Name is too short'
      });
    }

    if (password.length < 8) {
      return res.status(400).json({
        error: 'Password must be at least 8 characters'
      });
    }

    if (!normalizedEmail.includes('@')) {
      return res.status(400).json({
        error: 'Enter a valid email address'
      });
    }

    if (db.data.users.some(user => user.email === normalizedEmail)) {
      return res.status(409).json({
        error: 'An account with this email already exists'
      });
    }

    const safeRole =
      ['customer', 'professional'].includes(role)
        ? role
        : 'customer';

    const user = {
      id: createId('usr'),
      name: cleanName,
      email: normalizedEmail,
      passwordHash: await bcrypt.hash(password, 12),
      role: safeRole,
      createdAt: new Date().toISOString()
    };

    db.data.users.push(user);

    await save();

    const token = tokenFor(user);

    sendToUser(user.id, 'profile', {
      user: cleanUser(user)
    });

    res.status(201).json({
      token,
      user: cleanUser(user)
    });
  } catch (error) {
    next(error);
  }
});

/* =========================================================
   AUTH - LOGIN
========================================================= */

app.post('/api/auth/login', async (req, res, next) => {
  try {
    const {
      email,
      password
    } = req.body;

    const normalizedEmail =
      String(email || '')
        .trim()
        .toLowerCase();

    const user = db.data.users.find(
      item => item.email === normalizedEmail
    );

    if (
      !user ||
      !(await bcrypt.compare(
        String(password || ''),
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

/* =========================================================
   AUTH - CURRENT USER
========================================================= */

app.get('/api/auth/me', auth, (req, res) => {
  const user = db.data.users.find(
    item => item.id === req.user.id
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

/* =========================================================
   PROFESSIONALS - GET
========================================================= */

app.get('/api/professionals', (req, res) => {
  const q = String(req.query.q || '')
    .trim()
    .toLowerCase();

  const category = String(req.query.category || '')
    .trim()
    .toLowerCase();

  let rows = db.data.professionals;

  if (q) {
    rows = rows.filter(professional => {
      const searchable = [
        professional.name,
        professional.profession,
        professional.category,
        professional.location,
        ...(professional.skills || [])
      ]
        .filter(Boolean)
        .join(' ')
        .toLowerCase();

      return searchable.includes(q);
    });
  }

  if (category) {
    rows = rows.filter(
      professional =>
        String(professional.category || '')
          .toLowerCase() === category
    );
  }

  res.json({
    professionals: rows
  });
});

/* =========================================================
   PROFESSIONALS - CREATE
========================================================= */

app.post('/api/professionals', auth, async (req, res, next) => {
  try {
    if (!['professional', 'admin'].includes(req.user.role)) {
      return res.status(403).json({
        error: 'Professional account required'
      });
    }

    const {
      name,
      profession,
      category,
      skills,
      location,
      bio,
      hourlyRate,
      photo
    } = req.body;

    const professional = {
      id: createId('pro'),
      ownerId: req.user.id,
      name: String(name || '').trim(),
      profession: String(profession || '').trim(),
      category: String(category || 'Other').trim(),
      skills: Array.isArray(skills) ? skills.slice(0, 30) : [],
      location: String(location || '').trim(),
      bio: String(bio || '').trim(),
      hourlyRate: Number(hourlyRate || 0),
      photo: String(photo || '').trim(),
      role: 'professional',
      createdAt: new Date().toISOString()
    };

    if (!professional.name) {
      return res.status(400).json({
        error: 'Professional name is required'
      });
    }

    db.data.professionals.push(professional);

    await save();

    broadcast('professional_created', {
      professional
    });

    res.status(201).json({
      professional
    });
  } catch (error) {
    next(error);
  }
});

/* =========================================================
   PROJECTS - CREATE
========================================================= */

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
        item => item.id === professionalId
      );

      if (!professional) {
        return res.status(404).json({
          error: 'Professional not found'
        });
      }
    }

    const project = {
      id: createId('SC'),
      customerId: req.user.id,
      professionalId: professional
        ? professional.ownerId
        : null,
      title: String(title).trim(),
      category: String(category || 'Other').trim(),
      description: String(description).trim(),
      budget: Math.max(0, Number(budget || 0)),
      deadline: deadline || null,
      status: 'Request Sent',
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString()
    };

    db.data.projects.push(project);

    await save();

    broadcastProject(
      project,
      'project_created',
      { project }
    );

    res.status(201).json({
      project
    });
  } catch (error) {
    next(error);
  }
});

/* =========================================================
   PROJECTS - GET
========================================================= */

app.get('/api/projects', auth, (req, res) => {
  const projects = db.data.projects.filter(
    project =>
      project.customerId === req.user.id ||
      project.professionalId === req.user.id
  );

  res.json({
    projects
  });
});

/* =========================================================
   PROJECTS - UPDATE
========================================================= */

app.patch('/api/projects/:id', auth, async (req, res, next) => {
  try {
    const project = db.data.projects.find(
      item => item.id === req.params.id
    );

    if (!project) {
      return res.status(404).json({
        error: 'Project not found'
      });
    }

    const isCustomer =
      project.customerId === req.user.id;

    const isProfessional =
      project.professionalId === req.user.id;

    if (!isCustomer && !isProfessional) {
      return res.status(403).json({
        error: 'Not allowed'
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

    const {
      status,
      title,
      description,
      category,
      budget,
      deadline
    } = req.body;

    if (
      status &&
      !allowedStatuses.includes(status)
    ) {
      return res.status(400).json({
        error: 'Invalid project status'
      });
    }

    if (title !== undefined) {
      project.title = String(title).trim();
    }

    if (description !== undefined) {
      project.description =
        String(description).trim();
    }

    if (category !== undefined) {
      project.category =
        String(category).trim();
    }

    if (budget !== undefined) {
      project.budget =
        Math.max(0, Number(budget));
    }

    if (deadline !== undefined) {
      project.deadline = deadline;
    }

    if (status !== undefined) {
      project.status = status;
    }

    project.updatedAt =
      new Date().toISOString();

    await save();

    broadcastProject(
      project,
      'project_updated',
      { project }
    );

    res.json({
      project
    });
  } catch (error) {
    next(error);
  }
});

/* =========================================================
   PROBLEMS - CREATE
========================================================= */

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

    if (projectId) {
      const project = db.data.projects.find(
        item =>
          item.id === projectId &&
          (
            item.customerId === req.user.id ||
            item.professionalId === req.user.id
          )
      );

      if (!project) {
        return res.status(403).json({
          error: 'Project access denied'
        });
      }
    }

    const problem = {
      id: createId('problem'),
      userId: req.user.id,
      type: String(type || 'Other'),
      projectId: projectId || null,
      description: String(description).trim(),
      status: 'Open',
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString()
    };

    db.data.problems.push(problem);

    await save();

    sendToUser(
      req.user.id,
      'problem_created',
      { problem }
    );

    res.status(201).json({
      problem
    });
  } catch (error) {
    next(error);
  }
});

/* =========================================================
   PROBLEMS - GET
========================================================= */

app.get('/api/problems', auth, (req, res) => {
  res.json({
    problems: db.data.problems.filter(
      problem => problem.userId === req.user.id
    )
  });
});

/* =========================================================
   PROBLEMS - UPDATE
========================================================= */

app.patch('/api/problems/:id', auth, async (req, res, next) => {
  try {
    const problem = db.data.problems.find(
      item =>
        item.id === req.params.id &&
        item.userId === req.user.id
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
      problem.description =
        String(req.body.description).trim();
    }

    if (req.body.type !== undefined) {
      problem.type =
        String(req.body.type).trim();
    }

    problem.updatedAt =
      new Date().toISOString();

    await save();

    sendToUser(
      req.user.id,
      'problem_updated',
      { problem }
    );

    res.json({
      problem
    });
  } catch (error) {
    next(error);
  }
});

/* =========================================================
   MESSAGES - CREATE
========================================================= */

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

    const project = db.data.projects.find(
      item =>
        item.id === projectId &&
        (
          item.customerId === req.user.id ||
          item.professionalId === req.user.id
        )
    );

    if (!project) {
      return res.status(403).json({
        error: 'Project access denied'
      });
    }

    /*
      Do NOT trust toUserId from the browser.

      The server determines the other participant.
    */

    const recipientId =
      project.customerId === req.user.id
        ? project.professionalId
        : project.customerId;

    if (!recipientId) {
      return res.status(400).json({
        error: 'This project has no other participant yet'
      });
    }

    const message = {
      id: createId('msg'),
      projectId,
      fromUserId: req.user.id,
      toUserId: recipientId,
      text: String(text).trim(),
      createdAt: new Date().toISOString()
    };

    db.data.messages.push(message);

    await save();

    /*
      Send the message instantly to both participants.
    */

    sendToUser(
      req.user.id,
      'message',
      { message }
    );

    sendToUser(
      recipientId,
      'message',
      { message }
    );

    res.status(201).json({
      message
    });
  } catch (error) {
    next(error);
  }
});

/* =========================================================
   MESSAGES - GET
========================================================= */

app.get(
  '/api/messages/:projectId',
  auth,
  (req, res) => {
    const project = db.data.projects.find(
      item =>
        item.id === req.params.projectId &&
        (
          item.customerId === req.user.id ||
          item.professionalId === req.user.id
        )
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
  }
);

/* =========================================================
   FILE UPLOAD
========================================================= */

const upload = multer({
  dest: UPLOAD_DIR,

  limits: {
    fileSize: 10 * 1024 * 1024
  },

  fileFilter: (req, file, callback) => {
    const allowedMimeTypes = [
      'image/jpeg',
      'image/png',
      'image/webp',
      'image/gif',
      'video/mp4',
      'video/webm',
      'audio/mpeg',
      'audio/wav',
      'application/pdf'
    ];

    callback(
      null,
      allowedMimeTypes.includes(file.mimetype)
    );
  }
});

/*
  Only the uploads directory is publicly served.
  The database is NOT publicly accessible.
*/

app.use(
  '/uploads',
  express.static(UPLOAD_DIR, {
    index: false
  })
);

/* =========================================================
   UPLOAD ENDPOINT
========================================================= */

app.post(
  '/api/uploads',
  auth,
  upload.single('file'),
  async (req, res, next) => {
    try {
      if (!req.file) {
        return res.status(400).json({
          error: 'No valid file uploaded'
        });
      }

      res.status(201).json({
        file: {
          name: req.file.originalname,
          url: `/uploads/${req.file.filename}`,
          mime: req.file.mimetype,
          size: req.file.size
        }
      });
    } catch (error) {
      next(error);
    }
  }
);

/* =========================================================
   RAZORPAY - CREATE ORDER
========================================================= */

app.post(
  '/api/payments/order',
  auth,
  async (req, res, next) => {
    try {
      if (
        !process.env.RZP_KEY_ID ||
        !process.env.RZP_KEY_SECRET
      ) {
        return res.status(503).json({
          error:
            'Online payments are not configured. Add Razorpay credentials.'
        });
      }

      const projectId =
        String(req.body.projectId || '');

      const project =
        db.data.projects.find(
          item =>
            item.id === projectId &&
            item.customerId === req.user.id
        );

      if (!project) {
        return res.status(403).json({
          error:
            'Project not found or payment not allowed'
        });
      }

      /*
        IMPORTANT:

        Amount is taken from the stored project,
        not trusted from the browser.
      */

      const amountRupees =
        Number(project.budget || 0);

      const amount =
        Math.round(amountRupees * 100);

      if (
        !Number.isInteger(amount) ||
        amount < 100
      ) {
        return res.status(400).json({
          error:
            'Project budget must be at least ₹1.00'
        });
      }

      const razorpay = new Razorpay({
        key_id: process.env.RZP_KEY_ID,
        key_secret: process.env.RZP_KEY_SECRET
      });

      const receipt =
        createId('receipt');

      const order =
        await razorpay.orders.create({
          amount,
          currency: 'INR',
          receipt,
          notes: {
            customerId: req.user.id,
            projectId
          }
        });

      const payment = {
        id: createId('pay'),
        provider: 'razorpay',
        orderId: order.id,
        customerId: req.user.id,
        projectId,
        amount,
        currency: 'INR',
        status: 'created',
        createdAt: new Date().toISOString()
      };

      db.data.payments.push(payment);

      await save();

      sendToUser(
        req.user.id,
        'payment_created',
        { payment }
      );

      res.json({
        order,
        keyId: process.env.RZP_KEY_ID
      });
    } catch (error) {
      next(error);
    }
  }
);

/* =========================================================
   RAZORPAY - VERIFY PAYMENT
========================================================= */

app.post(
  '/api/payments/verify',
  auth,
  async (req, res, next) => {
    try {
      const {
        razorpay_order_id,
        razorpay_payment_id,
        razorpay_signature
      } = req.body;

      if (
        !razorpay_order_id ||
        !razorpay_payment_id ||
        !razorpay_signature
      ) {
        return res.status(400).json({
          error:
            'Incomplete payment verification data'
        });
      }

      const payment =
        db.data.payments.find(
          item =>
            item.orderId ===
              razorpay_order_id &&
            item.customerId ===
              req.user.id
        );

      if (!payment) {
        return res.status(404).json({
          error:
            'Payment order was not found'
        });
      }

      if (payment.status === 'paid') {
        return res.json({
          verified: true,
          payment
        });
      }

      if (!process.env.RZP_KEY_SECRET) {
        return res.status(503).json({
          error:
            'Razorpay secret is not configured'
        });
      }

      const expectedSignature =
        crypto
          .createHmac(
            'sha256',
            process.env.RZP_KEY_SECRET
          )
          .update(
            `${razorpay_order_id}|${razorpay_payment_id}`
          )
          .digest('hex');

      const expectedBuffer =
        Buffer.from(expectedSignature);

      const receivedBuffer =
        Buffer.from(
          String(razorpay_signature)
        );

      if (
        expectedBuffer.length !==
        receivedBuffer.length
      ) {
        return res.status(400).json({
          error:
            'Payment signature verification failed'
        });
      }

      const valid =
        crypto.timingSafeEqual(
          expectedBuffer,
          receivedBuffer
        );

      if (!valid) {
        return res.status(400).json({
          error:
            'Payment signature verification failed'
        });
      }

      payment.status = 'paid';
      payment.paymentId =
        razorpay_payment_id;
      payment.updatedAt =
        new Date().toISOString();

      await save();

      sendToUser(
        req.user.id,
        'payment_verified',
        { payment }
      );

      if (payment.projectId) {
        const project =
          db.data.projects.find(
            item =>
              item.id === payment.projectId
          );

        if (project) {
          project.status =
            'Payment Completed';

          project.updatedAt =
            new Date().toISOString();

          await save();

          broadcastProject(
            project,
            'project_updated',
            { project }
          );
        }
      }

      res.json({
        verified: true,
        payment
      });
    } catch (error) {
      next(error);
    }
  }
);

/* =========================================================
   AUTOMATIC REALTIME CLIENT INJECTION
========================================================= */

/*
  You DON'T need to edit index.html.

  Whenever the homepage is requested, this server adds
  the realtime JavaScript automatically.

  Therefore you don't need to search for </body> or </html>.
*/

function realtimeClientScript() {
  return `
<script id="skillconnect-realtime-client">
(() => {
  try {
    if (window.__SKILLCONNECT_REALTIME__) return;
    window.__SKILLCONNECT_REALTIME__ = true;

    const TOKEN_KEYS = [
      'token',
      'skillconnect_token',
      'authToken',
      'jwt'
    ];

    function getToken() {
      for (const key of TOKEN_KEYS) {
        const value = localStorage.getItem(key);

        if (value) {
          return value;
        }
      }

      return null;
    }

    let eventSource = null;
    let reconnectTimer = null;

    function connectRealtime() {
      const token = getToken();

      if (!token) {
        return;
      }

      if (
        eventSource &&
        eventSource.readyState !== EventSource.CLOSED
      ) {
        return;
      }

      try {
        eventSource = new EventSource(
          '/api/realtime?token=' +
          encodeURIComponent(token)
        );

        eventSource.addEventListener(
          'connected',
          event => {
            console.log(
              '[SkillConnect] Realtime connected',
              event.data
            );

            window.dispatchEvent(
              new CustomEvent(
                'skillconnect:realtime',
                {
                  detail: {
                    type: 'connected',
                    data: JSON.parse(event.data)
                  }
                }
              )
            );
          }
        );

        const events = [
          'project_created',
          'project_updated',
          'message',
          'problem_created',
          'problem_updated',
          'payment_created',
          'payment_verified',
          'professional_created',
          'profile'
        ];

        events.forEach(eventName => {
          eventSource.addEventListener(
            eventName,
            event => {
              let data = null;

              try {
                data = JSON.parse(event.data);
              } catch {
                data = event.data;
              }

              console.log(
                '[SkillConnect] Realtime:',
                eventName,
                data
              );

              window.dispatchEvent(
                new CustomEvent(
                  'skillconnect:realtime',
                  {
                    detail: {
                      type: eventName,
                      data
                    }
                  }
                )
              );

              /*
                Make realtime visible even if the existing
                frontend does not yet have event handlers.

                The page refreshes only for important data
                changes.
              */

              if (
                document.visibilityState === 'visible' &&
                (
                  eventName === 'project_created' ||
                  eventName === 'project_updated' ||
                  eventName === 'message' ||
                  eventName === 'problem_created' ||
                  eventName === 'problem_updated' ||
                  eventName === 'payment_verified'
                )
              ) {
                clearTimeout(
                  window.__SKILLCONNECT_REFRESH_TIMER__
                );

                window.__SKILLCONNECT_REFRESH_TIMER__ =
                  setTimeout(() => {
                    window.location.reload();
                  }, 700);
              }
            }
          );
        });

        eventSource.onerror = () => {
          console.log(
            '[SkillConnect] Realtime disconnected. Reconnecting...'
          );

          if (eventSource) {
            eventSource.close();
            eventSource = null;
          }

          clearTimeout(reconnectTimer);

          reconnectTimer = setTimeout(() => {
            connectRealtime();
          }, 3000);
        };

      } catch (error) {
        console.error(
          '[SkillConnect] Realtime error:',
          error
        );

        clearTimeout(reconnectTimer);

        reconnectTimer = setTimeout(() => {
          connectRealtime();
        }, 3000);
      }
    }

    /*
      Detect login/token changes.
    */

    window.addEventListener(
      'storage',
      event => {
        if (TOKEN_KEYS.includes(event.key)) {
          if (eventSource) {
            eventSource.close();
            eventSource = null;
          }

          connectRealtime();
        }
      }
    );

    /*
      Try immediately.
    */

    connectRealtime();

    /*
      Try again after the existing page JavaScript
      has had time to save the token.
    */

    setTimeout(connectRealtime, 1000);
    setTimeout(connectRealtime, 3000);
    setTimeout(connectRealtime, 6000);

    /*
      Public helper so your existing frontend can later
      manually reconnect if necessary.
    */

    window.SkillConnectRealtime = {
      connect: connectRealtime,

      disconnect: () => {
        if (eventSource) {
          eventSource.close();
          eventSource = null;
        }
      },

      isConnected: () => {
        return (
          eventSource &&
          eventSource.readyState ===
            EventSource.OPEN
        );
      }
    };

  } catch (error) {
    console.error(
      '[SkillConnect] Realtime client failed:',
      error
    );
  }
})();
</script>
`;
}

/* =========================================================
   SERVE INDEX.HTML
========================================================= */

app.get('/', (req, res, next) => {
  try {
    const indexPath =
      path.join(__dirname, 'index.html');

    if (!fs.existsSync(indexPath)) {
      return res.status(404).send(
        'index.html not found'
      );
    }

    let html =
      fs.readFileSync(indexPath, 'utf8');

    const script =
      realtimeClientScript();

    /*
      Inject before </body> if it exists.
    */

    if (/<\\/body>/i.test(html)) {
      html = html.replace(
        /<\\/body>/i,
        script + '</body>'
      );
    }

    /*
      If </body> doesn't exist, inject before </html>.
    */

    else if (/<\\/html>/i.test(html)) {
      html = html.replace(
        /<\\/html>/i,
        script + '</html>'
      );
    }

    /*
      If neither closing tag exists, append the script.
    */

    else {
      html += script;
    }

    res.type('html').send(html);

  } catch (error) {
    next(error);
  }
});

/* =========================================================
   INDEX.HTML DIRECT REQUEST
========================================================= */

app.get('/index.html', (req, res) => {
  res.redirect('/');
});

/* =========================================================
   ERROR HANDLER
========================================================= */

app.use((error, req, res, next) => {
  console.error(
    '[SkillConnect Error]',
    error
  );

  if (res.headersSent) {
    return next(error);
  }

  res.status(500).json({
    error: 'Internal server error'
  });
});

/* =========================================================
   START SERVER
========================================================= */

app.listen(PORT, () => {
  console.log('');
  console.log('====================================');
  console.log('       SKILLCONNECT SERVER');
  console.log('====================================');
  console.log(`Port: ${PORT}`);
  console.log('Realtime: ENABLED');
  console.log('SSE: /api/realtime');
  console.log('Database: data/db.json');
  console.log('Uploads: uploads/');
  console.log('====================================');
  console.log('');
});