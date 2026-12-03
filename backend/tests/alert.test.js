require('./setup');
const {test,before,after}=require('node:test');
const assert=require('node:assert/strict');
const crypto=require('node:crypto');
const nodemailer=require('nodemailer');
const {redisClient,connectRedis}=require('../config/redis');
const originalTransport=nodemailer.createTransport;
const originalEnabled=process.env.EMAIL_ALERTS_ENABLED;
let messages=[], failSend=false, failVerify=false;
nodemailer.createTransport=()=>({
 verify:async()=>{if(failVerify)throw new Error('Simulated SMTP verification failure');},
 sendMail:async message=>{if(failSend)throw new Error('Simulated SMTP delivery failure');messages.push(message);return {accepted:[message.to]};}
});
const {sendSecurityAlert,verifyEmailConnection}=require('../services/emailService');
const {sendLoginAlert}=require('../services/alertService');
nodemailer.createTransport=originalTransport;
const user={name:'Alert Test User',email:`alert-${crypto.randomUUID()}@example.test`};
const types=['HIGH_RISK','IMPOSSIBLE_TRAVEL','NEW_DEVICE','FAILED_ATTEMPTS','DEVICE_REVOKED','MFA_CHANGED'];
const key=type=>`security:alert:${crypto.createHash('sha256').update(user.email.toLowerCase()).digest('hex')}:${type}`;
const assessment={ipAddress:'192.0.2.10',risk:{riskLevel:'HIGH',riskScore:85},location:{country:'IN',city:'Ahmedabad'},travel:{assessed:true,impossibleTravel:true}};
before(async()=>{assert.equal(process.env.NODE_ENV,'test');await connectRedis();process.env.EMAIL_ALERTS_ENABLED='true';});
after(async()=>{try{if(redisClient.isReady)await redisClient.del(types.map(key));}finally{if(originalEnabled===undefined)delete process.env.EMAIL_ALERTS_ENABLED;else process.env.EMAIL_ALERTS_ENABLED=originalEnabled;if(redisClient.isOpen)await redisClient.quit();}});
test('ALT-01: Disabled alerts do not send mail',async()=>{process.env.EMAIL_ALERTS_ENABLED='false';try{assert.equal(await sendLoginAlert({user,type:'HIGH_RISK'}),false);assert.equal(await sendSecurityAlert({to:user.email}),false);assert.equal(messages.length,0);}finally{process.env.EMAIL_ALERTS_ENABLED='true';}});
test('ALT-02: Missing recipient rejected',async()=>{assert.equal(await sendLoginAlert({user:null,type:'HIGH_RISK'}),false);});
test('ALT-03: Unknown alert type rejected',async()=>{assert.equal(await sendLoginAlert({user,type:'UNKNOWN'}),false);});
for(const [i,type] of types.entries())test(`ALT-${String(i+4).padStart(2,'0')}: ${type} notification`,async()=>{const count=messages.length;assert.equal(await sendLoginAlert({user,type,assessment}),true);assert.equal(messages.length,count+1);const mail=messages.at(-1);assert.equal(mail.to,user.email);assert.match(mail.subject,/^AuthShield AI - /);assert.match(mail.text,/Risk Score: 85/);assert.match(mail.text,/Impossible Travel: Detected/);assert.match(mail.text,/Never share your password/);});
test('ALT-10: Duplicate alert suppressed',async()=>{const count=messages.length;assert.equal(await sendLoginAlert({user,type:'HIGH_RISK'}),false);assert.equal(messages.length,count);});
test('ALT-11: Cooldown has correct TTL',async()=>{const ttl=await redisClient.ttl(key('HIGH_RISK'));assert.ok(ttl>0&&ttl<=900);});
test('ALT-12: SMTP verification success',async()=>{assert.equal(await verifyEmailConnection(),true);});
test('ALT-13: SMTP verification failure',async()=>{failVerify=true;try{assert.equal(await verifyEmailConnection(),false);}finally{failVerify=false;}});
test('ALT-14: SMTP delivery failure',async()=>{failSend=true;try{assert.equal(await sendSecurityAlert({to:user.email,subject:'Test',text:'Test'}),false);}finally{failSend=false;}});
test('ALT-15: Missing assessment handled',async()=>{await redisClient.del(key('NEW_DEVICE'));assert.equal(await sendLoginAlert({user:{email:user.email},type:'NEW_DEVICE'}),true);assert.match(messages.at(-1).text,/Dear User/);assert.match(messages.at(-1).text,/Impossible Travel: Not assessed/);});
test('ALT-16: Normal travel message',async()=>{await redisClient.del(key('NEW_DEVICE'));assert.equal(await sendLoginAlert({user,type:'NEW_DEVICE',assessment:{travel:{assessed:true,impossibleTravel:false}}}),true);assert.match(messages.at(-1).text,/Impossible Travel: Not detected/);});
test('ALT-17: Redis failure handled',async()=>{const original=redisClient.set;redisClient.set=async()=>{throw new Error('Simulated Redis failure');};try{assert.equal(await sendLoginAlert({user,type:'HIGH_RISK'}),false);}finally{redisClient.set=original;}});
test('ALT-18: Concurrent duplicate alerts suppressed',async()=>{await redisClient.del(key('HIGH_RISK'));const count=messages.length;const results=await Promise.all([sendLoginAlert({user,type:'HIGH_RISK'}),sendLoginAlert({user,type:'HIGH_RISK'})]);assert.equal(results.filter(Boolean).length,1);assert.equal(messages.length,count+1);});
