import express from 'express';
import cors from 'cors';
import helmet from 'helmet';
import dotenv from 'dotenv';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import multer from 'multer';
import crypto from 'crypto';
import path from 'path';
import { fileURLToPath } from 'url';
import { Low } from 'lowdb';
import { JSONFile } from 'lowdb/node';
import Razorpay from 'razorpay';

dotenv.config();
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PORT = Number(process.env.PORT || 3000);
const JWT_SECRET = process.env.JWT_SECRET || 'change-this-secret-before-production';
const adapter = new JSONFile(path.join(__dirname, 'data', 'db.json'));
const db = new Low(adapter, {users:[],professionals:[],services:[],projects:[],problems:[],messages:[],portfolio:[],payments:[],reviews:[]});
await db.read();
if (!db.data) db.data = {users:[],professionals:[],services:[],projects:[],problems:[],messages:[],portfolio:[],payments:[],reviews:[]};
const save = async () => { await db.write(); };

const app = express();
app.use(helmet({contentSecurityPolicy:false}));
app.use(cors());
app.use(express.json({limit:'2mb'}));
app.use(express.urlencoded({extended:true}));
app.use('/uploads', express.static(path.join(__dirname,'uploads')));
app.use(express.static(path.join(__dirname)));

const upload = multer({
  dest:path.join(__dirname,'uploads'),
  limits:{fileSize:50*1024*1024},
  fileFilter:(req,file,cb)=>{
    const allowed=['image/','video/','audio/','application/pdf','text/'];
    cb(null, allowed.some(x=>file.mimetype.startsWith(x)));
  }
});

function tokenFor(user){return jwt.sign({id:user.id,email:user.email,role:user.role},JWT_SECRET,{expiresIn:'7d'});}
function auth(req,res,next){
  const h=req.headers.authorization||''; const token=h.startsWith('Bearer ')?h.slice(7):null;
  if(!token) return res.status(401).json({error:'Authentication required'});
  try{req.user=jwt.verify(token,JWT_SECRET); next();}catch{res.status(401).json({error:'Invalid or expired session'});}
}
function id(prefix){return `${prefix}_${crypto.randomUUID()}`;}
function cleanUser(u){const {passwordHash,...safe}=u;return safe;}

app.get('/api/health',(req,res)=>res.json({ok:true,service:'SkillConnect',time:new Date().toISOString()}));

app.post('/api/auth/register',async(req,res)=>{
  const {name,email,password,role='customer'}=req.body;
  if(!name||!email||!password) return res.status(400).json({error:'Name, email and password are required'});
  if(password.length<8) return res.status(400).json({error:'Password must be at least 8 characters'});
  const normalized=email.trim().toLowerCase();
  if(db.data.users.some(u=>u.email===normalized)) return res.status(409).json({error:'An account with this email already exists'});
  const user={id:id('usr'),name:name.trim(),email:normalized,passwordHash:await bcrypt.hash(password,12),role:['customer','professional'].includes(role)?role:'customer',createdAt:new Date().toISOString()};
  db.data.users.push(user);
  await save();
  res.status(201).json({token:tokenFor(user),user:cleanUser(user)});
});

app.post('/api/auth/login',async(req,res)=>{
  const {email,password}=req.body; const user=db.data.users.find(u=>u.email===String(email||'').trim().toLowerCase());
  if(!user||!(await bcrypt.compare(password||'',user.passwordHash))) return res.status(401).json({error:'Invalid email or password'});
  res.json({token:tokenFor(user),user:cleanUser(user)});
});
app.get('/api/auth/me',auth,(req,res)=>{const u=db.data.users.find(x=>x.id===req.user.id); if(!u)return res.status(404).json({error:'User not found'});res.json({user:cleanUser(u)});});

app.get('/api/professionals',async(req,res)=>{
  const q=String(req.query.q||'').toLowerCase(); const category=String(req.query.category||'').toLowerCase();
  let rows=db.data.professionals;
  if(q) rows=rows.filter(p=>[p.name,p.profession,p.category,...(p.skills||[]),p.location].join(' ').toLowerCase().includes(q));
  if(category) rows=rows.filter(p=>String(p.category).toLowerCase()===category);
  res.json({professionals:rows});
});

app.post('/api/professionals',auth,async(req,res)=>{
  if(!['professional','admin'].includes(req.user.role)) return res.status(403).json({error:'Professional account required'});
  const p={id:id('pro'),ownerId:req.user.id,...req.body,role:'professional',createdAt:new Date().toISOString()};
  db.data.professionals.push(p); await save(); res.status(201).json({professional:p});
});

app.post('/api/projects',auth,async(req,res)=>{
  const {title,category,description,budget,deadline,professionalId}=req.body;
  if(!title||!description) return res.status(400).json({error:'Title and description are required'});
  const project={id:id('SC'),customerId:req.user.id,professionalId:professionalId||null,title,category:category||'Other',description,budget:Number(budget||0),deadline:deadline||null,status:'Request Sent',createdAt:new Date().toISOString(),updatedAt:new Date().toISOString()};
  db.data.projects.push(project); await save(); res.status(201).json({project});
});
app.get('/api/projects',auth,async(req,res)=>{
  const projects=db.data.projects.filter(p=>p.customerId===req.user.id||p.professionalId===req.user.id);res.json({projects});
});
app.patch('/api/projects/:id',auth,async(req,res)=>{
  const p=db.data.projects.find(x=>x.id===req.params.id); if(!p)return res.status(404).json({error:'Project not found'});
  if(p.customerId!==req.user.id&&p.professionalId!==req.user.id)return res.status(403).json({error:'Not allowed'});
  const allowed=['Offer / Quote','Payment','Project Started','In Progress','Review','Revision','Completed','Payment Completed'];
  if(req.body.status&&!allowed.includes(req.body.status))return res.status(400).json({error:'Invalid project status'});
  Object.assign(p,req.body,{updatedAt:new Date().toISOString()}); await save();res.json({project:p});
});

app.post('/api/problems',auth,async(req,res)=>{
  const {type,projectId,description}=req.body;
  if(!description) return res.status(400).json({error:'Description is required'});
  const problem={id:id('problem'),userId:req.user.id,type:type||'Other',projectId:projectId||null,description,status:'Open',createdAt:new Date().toISOString(),updatedAt:new Date().toISOString()};
  db.data.problems.push(problem);await save();res.status(201).json({problem});
});
app.get('/api/problems',auth,async(req,res)=>res.json({problems:db.data.problems.filter(p=>p.userId===req.user.id)}));
app.patch('/api/problems/:id',auth,async(req,res)=>{const p=db.data.problems.find(x=>x.id===req.params.id&&x.userId===req.user.id);if(!p)return res.status(404).json({error:'Problem not found'});if(req.body.status&&!['Open','In Progress','Resolved','Closed'].includes(req.body.status))return res.status(400).json({error:'Invalid status'});Object.assign(p,req.body,{updatedAt:new Date().toISOString()});await save();res.json({problem:p});});

app.post('/api/messages',auth,async(req,res)=>{const {projectId,toUserId,text}=req.body;if(!projectId||!text)return res.status(400).json({error:'Project and message are required'});const p=db.data.projects.find(x=>x.id===projectId&&(x.customerId===req.user.id||x.professionalId===req.user.id));if(!p)return res.status(403).json({error:'Project access denied'});const m={id:id('msg'),projectId,fromUserId:req.user.id,toUserId:toUserId||null,text,createdAt:new Date().toISOString()};db.data.messages.push(m);await save();res.status(201).json({message:m});});
app.get('/api/messages/:projectId',auth,async(req,res)=>{const p=db.data.projects.find(x=>x.id===req.params.projectId&&(x.customerId===req.user.id||x.professionalId===req.user.id));if(!p)return res.status(403).json({error:'Project access denied'});res.json({messages:db.data.messages.filter(m=>m.projectId===p.id)});});

app.post('/api/uploads',auth,upload.single('file'),async(req,res)=>{if(!req.file)return res.status(400).json({error:'No valid file uploaded'});res.status(201).json({file:{name:req.file.originalname,url:`/uploads/${req.file.filename}`,mime:req.file.mimetype,size:req.file.size}});});

app.post('/api/payments/order',auth,async(req,res)=>{
  if(!process.env.RZP_KEY_ID||!process.env.RZP_KEY_SECRET)return res.status(503).json({error:'Online payments are not configured. Add Razorpay credentials to .env.'});
  const amount=Number(req.body.amount); if(!Number.isInteger(amount)||amount<100)return res.status(400).json({error:'Amount must be at least ₹1.00 and supplied in paise'});
  const razorpay=new Razorpay({key_id:process.env.RZP_KEY_ID,key_secret:process.env.RZP_KEY_SECRET});
  const order=await razorpay.orders.create({amount,currency:'INR',receipt:id('receipt'),notes:{customerId:req.user.id,projectId:req.body.projectId||''}});
  db.data.payments.push({id:id('pay'),provider:'razorpay',orderId:order.id,customerId:req.user.id,projectId:req.body.projectId||null,amount,currency:'INR',status:'created',createdAt:new Date().toISOString()});await save();res.json({order,keyId:process.env.RZP_KEY_ID});
});
app.post('/api/payments/verify',auth,async(req,res)=>{
  const {razorpay_order_id,razorpay_payment_id,razorpay_signature}=req.body; if(!razorpay_order_id||!razorpay_payment_id||!razorpay_signature)return res.status(400).json({error:'Incomplete payment verification data'});
  const expected=crypto.createHmac('sha256',process.env.RZP_KEY_SECRET||'').update(`${razorpay_order_id}|${razorpay_payment_id}`).digest('hex');
  if(!crypto.timingSafeEqual(Buffer.from(expected),Buffer.from(razorpay_signature)))return res.status(400).json({error:'Payment signature verification failed'});
  const payment=db.data.payments.find(p=>p.orderId===razorpay_order_id&&p.customerId===req.user.id);if(payment){payment.status='paid';payment.paymentId=razorpay_payment_id;payment.updatedAt=new Date().toISOString();await save();}
  res.json({verified:true,payment});
});

app.get('/{*splat}', (req, res) => {
  res.sendFile(path.join(__dirname, 'index.html'));
});
app.listen(PORT,()=>console.log(`SkillConnect running on http://localhost:${PORT}`));
