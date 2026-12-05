require('dotenv').config();
const express=require('express'),mongoose=require('mongoose'),jwt=require('jsonwebtoken'),rl=require('express-rate-limit'),crypto=require('crypto'),path=require('path');
const {MONGO_URI,ADMIN_USER,ADMIN_PASS,JWT_SECRET,PORT=3000}=process.env;
if(!MONGO_URI||!ADMIN_USER||!ADMIN_PASS||!JWT_SECRET){console.error('املأ ملف .env الأول (شوف .env.example)');process.exit(1)}
mongoose.connect(MONGO_URI).then(()=>console.log('MongoDB connected')).catch(e=>{console.error(e.message);process.exit(1)});
const Complaint=mongoose.model('Complaint',new mongoose.Schema({
  name:{type:String,required:true,maxlength:100},
  aid:{type:String,required:true,match:/^\d{4,20}$/},
  year:{type:String,required:true,enum:['الفرقة الأولى','الفرقة الثانية','الفرقة الثالثة','الفرقة الرابعة']},
  type:{type:String,required:true,enum:['دراسية','ميدانية','عامة']},
  text:{type:String,required:true,minlength:10,maxlength:3000}
},{timestamps:true}));
const app=express();app.use(express.json({limit:'20kb'}));
app.use(express.static(path.join(__dirname,'public')));
const eq=(a,b)=>{const x=crypto.createHash('sha256').update(String(a)).digest(),y=crypto.createHash('sha256').update(String(b)).digest();return crypto.timingSafeEqual(x,y)};
const auth=(q,s,n)=>{try{jwt.verify((q.headers.authorization||'').slice(7),JWT_SECRET);n()}catch{s.status(401).json({error:'unauthorized'})}};
app.post('/api/complaints',rl({windowMs:6e4,max:8}),async(q,s)=>{
  try{const {name,aid,year,type,text}=q.body;await Complaint.create({name:String(name).trim(),aid:String(aid).trim(),year,type,text:String(text).trim()});s.status(201).json({ok:1})}
  catch(e){s.status(400).json({error:'invalid'})}});
app.post('/api/login',rl({windowMs:9e5,max:10}),(q,s)=>{
  const {user,pass}=q.body||{};
  if(eq(user,ADMIN_USER)&eq(pass,ADMIN_PASS))return s.json({token:jwt.sign({a:1},JWT_SECRET,{expiresIn:'8h'})});
  s.status(401).json({error:'bad'})});
app.get('/api/complaints',auth,async(q,s)=>s.json(await Complaint.find().sort({createdAt:-1}).limit(20000).lean()));
app.delete('/api/complaints/:id',auth,async(q,s)=>{await Complaint.findByIdAndDelete(q.params.id);s.json({ok:1})});
app.listen(PORT,()=>console.log('http://localhost:'+PORT));
