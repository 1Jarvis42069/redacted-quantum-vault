import {test} from 'node:test';
import assert from 'node:assert/strict';
import {Keypair} from '@solana/web3.js';
import {intentOf} from '../src/review.ts';
import {rig} from './r1-chain.ts';
import {reviewSession} from '../src/review.ts';
import {buildRelayPlan} from '../src/relay-plan.ts';
import {HELP} from '../src/cli.ts';
import {tools} from '../src/mcp.ts';
const mismatch=(message:string)=>(e:any)=>e.code==='REVIEW_MISMATCH' && e.message.includes(message);
for(const field of ['instruction digest','session nullifier','instruction nullifier','instruction recipient','session recipient'] as const) test('B2-F4 intentOf binds '+field,()=>{
 const c=rig(),s=structuredClone(c.session); intentOf(s);
 if(field==='session nullifier')s.nullifierHashHex='00'.repeat(32);
 else if(field==='session recipient')s.recipient=Keypair.generate().publicKey.toBase58();
 else {
 const ix=s.txs.flatMap(t=>t.ixs).find(ix=>ix.op===41)!;
 if(field==='instruction recipient')ix.accounts[9]!.pubkey=Keypair.generate().publicKey.toBase58();
 else {const d=Buffer.from(ix.dataB64,'base64');const offset=field==='instruction digest'?1:33;d[offset]=d[offset]!^1;ix.dataB64=d.toString('base64');}
 }
 const message={'instruction digest':'different input digest','session nullifier':"not the session's",'instruction nullifier':'another nullifier','instruction recipient':"not the proof's recipient",'session recipient':"session recipient"}[field];
 assert.throws(()=>intentOf(s),mismatch(message));
});

test('B2-F1 SDK refuses below-rent recipient; CLI and MCP explain refusal',async()=>{
 const c=rig();const b={...c.f,setupInput:Buffer.from(c.f.setupInput),publicBin:Buffer.from(c.f.publicBin)};
 const amount=1700560n;
 for(let j=0;j<4;j++){const limb=(amount>>BigInt(16*j))&65535n;b.publicBin.writeBigUInt64LE(limb,(44+j)*8);b.setupInput.writeUInt32LE(Number(limb),b.setupInput.length-196+(44+j)*4);}
 const session=buildRelayPlan({programId:new (await import('@solana/web3.js')).PublicKey(c.session.programId),payer:c.kp.publicKey,kind:'withdraw',...b});
 const r=await reviewSession({connection:c.connection,session,level:'low'});
 assert.ok(r.blockers.some(b=>b.code==='DESTINATION_BELOW_RENT' && b.message.includes('rent minimum')));
 assert.ok(HELP.withdraw!.includes('rent minimum'));
 assert.ok(JSON.stringify(tools()).includes('rent minimum'));
});

test('B2-F1 SDK review blocks a sysvar-owned destination',async()=>{
 const {PublicKey}=await import('@solana/web3.js');
 const c=rig(),dest=new PublicKey(c.session.recipient);
 const before=await reviewSession({connection:c.connection,session:c.session,level:'low'});
 assert.ok(!before.blockers.some(b=>b.code==='DESTINATION_IS_SYSVAR'),'control: ordinary destination is not blocked');
 c.overrides.set(dest.toBase58(),{...c.acct(Buffer.alloc(40),1_000_000_000),owner:new PublicKey('Sysvar1111111111111111111111111111111111111')});
 const r=await reviewSession({connection:c.connection,session:c.session,level:'low'});
 assert.ok(r.blockers.some(b=>b.code==='DESTINATION_IS_SYSVAR'));
});
