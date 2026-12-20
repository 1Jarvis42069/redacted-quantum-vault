import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Keypair, PublicKey } from '@solana/web3.js';
import { createRelayer } from '../src/service.ts';
import { Journal } from '../src/journal.ts';
import { precheck } from '../src/admission.ts';
import { planDigest, publicFromSetupInput } from '@redacted-usd/pool-sdk';
import { fixture, PROGRAM } from './fixtures.ts';
import { mockChain, upload, publicOf } from './chain-mock.ts';
const tempDirs: string[] = [];
const temp = () => { const dir=mkdtempSync(join(tmpdir(),'b2-reviewer-'));tempDirs.push(dir);return new Journal(dir); };
after(()=>{for(const dir of tempDirs)rmSync(dir,{recursive:true,force:true});});
const err = {err:{InstructionError:[0,{Custom:21}]}};

const is = (code: string) => (e: any) => e.code === code;
test('B2-F1 below-rent payout is refused before any stake is posted', async()=>{
 const kp=Keypair.generate(), b=fixture(), amount=1700560n;
 const p=Buffer.from(b.publicBin), s=Buffer.from(b.setupInput);
 for(let j=0;j<4;j++){let limb=Number((amount>>BigInt(16*j))&65535n);p.writeBigUInt64LE(BigInt(limb),(44+j)*8);s.writeUInt32LE(limb,s.length-196+(44+j)*4);}
 const small={...b,publicBin:p,setupInput:s}, c=mockChain(kp);
 const {body,session}=upload(kp,small);
 await assert.rejects(precheck(c.connection,session,publicFromSetupInput(s),1120560n),is('DESTINATION_BELOW_RENT'));
 const r=await createRelayer({connection:c.connection,keypair:kp,programId:PROGRAM,journal:temp(),verify:async()=>({public:publicOf(small)}),pollMs:1});
 try { for(let i=0;i<3;i++) await assert.rejects(r.submit(body),is('DESTINATION_BELOW_RENT')); assert.equal(c.sends.length,0); }finally{r.close();}
});
for(const where of ['birth','upload','cleanup'] as const) test('B2-F3 31 minute RPC outage after '+where+' resumes after restart',async()=>{
 const kp=Keypair.generate(), c=mockChain(kp,op=>where==='cleanup' && op===39?err:'ok'), journal=temp();
 const send=c.connection.sendRawTransaction.bind(c.connection);let tripped=false, clock=0;
 c.connection.sendRawTransaction=async(raw,opts)=>{let sig=await send(raw,opts);if(!tripped&&(where==='birth'?c.sends.at(-1)!.ops.length===3:where==='upload'?c.sends.at(-1)!.op===46:c.sends.at(-1)!.op===45)){tripped=true;c.setDown(true);}return sig;};
 const opts={connection:c.connection,keypair:kp,programId:PROGRAM,journal,verify:async()=>({public:publicOf()}),pollMs:1,retryMs:1,stepMs:100,maxWaits:2,now:()=>clock};
 const r=await createRelayer(opts); const {body}=upload(kp); const {jobId}=await r.submit(body);
 try {
  for(let i=0;i<1000 && !tripped;i++) await new Promise(res=>setTimeout(res,2));
  assert.ok(tripped); clock=31*60_000;
  await new Promise(res=>setTimeout(res,350));
  assert.notEqual(journal.load()[0]!.meta.state,'failed','RPC uncertainty must retain resumable work');
 }finally{r.close();await r.idle(jobId);}
 // Frozen journals could already have been terminalized by an RPC outage.
 if(where==='birth'||where==='cleanup') {
  const meta=journal.load()[0]!.meta;
  journal.saveMeta({...meta,state:'failed',endedMs:clock,code:where==='birth'?'RELAY_RPC':'RECLAIM_FAILED'});
 }
 c.setDown(false); const resumed=await createRelayer(opts);
 try {await resumed.idle(jobId); assert.equal(resumed.status(jobId).state,where==='cleanup'?'failed':'done');
 assert.ok(c.sends.some(s=>s.op===(where==='cleanup'?45:42)),'stake path completes');
 if(where==='cleanup')assert.ok(journal.load()[0]!.meta.cleanup?.reclaim.signature,'reclaim is confirmed after restart');
 assert.equal(new Set(c.sends.filter(s=>s.ops.length===3).map(s=>s.sig)).size,1,'birth bytes preserved');
 }finally{resumed.close();}
});

test('B2-F4 admission guards refuse before spending; boundary controls pass',async()=>{
 const kp=Keypair.generate(),c=mockChain(kp),{session}=upload(kp),st=publicFromSetupInput(fixture().setupInput);
 const {poolPda,floatPda}=await import('@redacted-usd/pool-sdk');
 const pool=poolPda(PROGRAM),float=floatPda(PROGRAM);
 await precheck(c.connection,session,st,1120560n);
 for(const [key,info,code] of [
  [float,c.account(Buffer.alloc(64),0),'FLOAT_SHORT'],
  [pool,c.account(Buffer.from((await c.connection.getMultipleAccountsInfo([pool]))[0]!.data),0),'POOL_SHORT'],
 ] as const){c.overrides.set(key.toBase58(),info);await assert.rejects(precheck(c.connection,session,st,1120560n),is(code));c.overrides.delete(key.toBase58());}
 const data=Buffer.from((await c.connection.getMultipleAccountsInfo([pool]))[0]!.data);data.writeBigUInt64LE(st.pubAmount-1n,40);
 c.overrides.set(pool.toBase58(),c.account(data));await assert.rejects(precheck(c.connection,session,st,1120560n),is('VALUE_CAP'));c.overrides.clear();
});
test('B2-F1 sysvar-owned recipient is refused before any stake is posted (runtime demotes its write lock)',async()=>{
 const kp=Keypair.generate(),c=mockChain(kp),{body,session}=upload(kp),st=publicFromSetupInput(fixture().setupInput);
 const {PublicKey}=await import('@solana/web3.js');
 c.overrides.set(new PublicKey(st.recipient).toBase58(),c.account(Buffer.alloc(40),1_000_000_000,new PublicKey('Sysvar1111111111111111111111111111111111111')));
 await assert.rejects(precheck(c.connection,session,st,1120560n),is('RELAY_RECIPIENT'));
 const r=await createRelayer({connection:c.connection,keypair:kp,programId:PROGRAM,journal:temp(),verify:async()=>({public:publicOf()}),pollMs:1});
 try{await assert.rejects(r.submit(body),is('RELAY_RECIPIENT'));assert.equal(c.sends.length,0);}finally{r.close();}
 c.overrides.clear(); await precheck(c.connection,session,st,1120560n); // control: the same upload passes with an ordinary recipient
});
test('B2-F4 service applies hot-wallet check before creating job or sending',async()=>{
 const kp=Keypair.generate(),c=mockChain(kp),journal=temp();c.overrides.set(kp.publicKey.toBase58(),c.account(Buffer.alloc(0),1_000));
 const r=await createRelayer({connection:c.connection,keypair:kp,programId:PROGRAM,journal,verify:async()=>({public:publicOf()}),pollMs:1});
 try{await assert.rejects(r.submit(upload(kp).body),is('RELAY_HOT_WALLET_SHORT'));assert.equal(journal.load().length,0);assert.equal(c.sends.length,0);}finally{r.close();}
});
// owner 2026-12-11: no cap on the relayer key's balance; a key holding more than the old 5 SOL takes the job.
test('no balance cap: the service accepts a job with 6 SOL in the hot wallet',async()=>{
 const kp=Keypair.generate(),c=mockChain(kp),journal=temp();c.overrides.set(kp.publicKey.toBase58(),c.account(Buffer.alloc(0),6_000_000_000));
 const r=await createRelayer({connection:c.connection,keypair:kp,programId:PROGRAM,journal,verify:async()=>({public:publicOf()}),pollMs:1});
 let jobId:string|undefined;
 try{({jobId}=await r.submit(upload(kp).body));assert.equal(journal.load().length,1);}finally{r.close();if(jobId)await r.idle(jobId);}
});

test('B2-F1 reclaimed unpaid job is not admitted unchanged, including restart',async()=>{
 const kp=Keypair.generate(),c=mockChain(kp,op=>op===41?err:'ok'),journal=temp(),body=upload(kp).body;
 const opts={connection:c.connection,keypair:kp,programId:PROGRAM,journal,verify:async()=>({public:publicOf()}),pollMs:1};
 const r=await createRelayer(opts);let jobId:string;
 try{({jobId}=await r.submit(body));await r.idle(jobId);assert.equal(r.status(jobId).state,'failed');assert.equal(journal.load()[0]!.meta.readmit,false,'a reclaim must not grant another admission');assert.ok(c.sends.some(s=>s.op===45));await assert.rejects(r.submit(body),is('RELAY_DUPLICATE'));}finally{r.close();}
 // Old services marked reclaimed jobs readmit=true; do not trust that flag for a cleanup tombstone.
 const meta=journal.load()[0]!.meta;journal.saveMeta({...meta,readmit:true});
 const again=await createRelayer(opts);try{await assert.rejects(again.submit(body),is('RELAY_DUPLICATE'));}finally{again.close();}
});

test('B2-F3 confirmed progress resets the wait count',async()=>{
 const kp=Keypair.generate(),c=mockChain(kp),journal=temp(),{session}=upload(kp),id='ab'.repeat(16);
 journal.create({v:1,id,digest:planDigest(session),nullifierHash:session.nullifierHashHex,state:'waiting',outlay:'0',attempts:7,createdMs:0,endedMs:null},session);
 const r=await createRelayer({connection:c.connection,keypair:kp,programId:PROGRAM,journal,verify:async()=>({public:publicOf()}),pollMs:1});
 try{await r.idle(id);assert.equal(r.status(id).state,'done');assert.equal(journal.load()[0]!.meta.attempts,0);}finally{r.close();}
});
test('B2-F3 cleanup starts with a fresh wait count',async()=>{
 const kp=Keypair.generate(),c=mockChain(kp,op=>op===41?err:'ok'),journal=temp(),{session}=upload(kp),id='cd'.repeat(16);
 const s={...session,txs:session.txs.map(t=>({...t,signature:t.ixs.some(ix=>ix.op===41||ix.op===42)?null:'prior-confirmed'}))};
 journal.create({v:1,id,digest:planDigest(s),nullifierHash:session.nullifierHashHex,state:'waiting',outlay:'0',attempts:7,createdMs:0,endedMs:null},s);
 const r=await createRelayer({connection:c.connection,keypair:kp,programId:PROGRAM,journal,verify:async()=>({public:publicOf()}),pollMs:1});
 try{await r.idle(id);assert.equal(r.status(id).state,'failed');assert.ok(journal.load()[0]!.meta.cleanup?.reclaim.signature);assert.equal(journal.load()[0]!.meta.attempts,0);}finally{r.close();}
});

test('B2-F1 rent boundary uses maximum K and an empty account (B3-D2: the recipient balance and size do not count)',async()=>{
 const kp=Keypair.generate(),c=mockChain(kp),{session}=upload(kp),st=publicFromSetupInput(fixture().setupInput);
 const {SystemProgram}=await import('@solana/web3.js');
 const rent0=128n*6960n, fee=100000n, kmax=1120560n+96n*5000n, edge=rent0+fee+kmax;
 const dest=(size:number,balance:bigint)=>c.overrides.set(new PublicKey(st.recipient).toBase58(),c.account(Buffer.alloc(size),Number(balance),SystemProgram.programId));
 for(const [size,balance] of [[0,0n],[0,10n**9n],[128,10n**9n]] as const){
  dest(size,balance);
  await assert.rejects(precheck(c.connection,session,{...st,pubAmount:edge-1n},1120560n),is('DESTINATION_BELOW_RENT'));
  await precheck(c.connection,session,{...st,pubAmount:edge},1120560n);
 }
});
