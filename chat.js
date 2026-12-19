(()=>{
"use strict";
// ---------- Chat ----------
// Group chat: every member can read it. Stored as plain text.
// Private chats: between two people. Each message is locked (encrypted) on the sender's device
// before it is sent, using a key only the two people's devices hold. The database only ever
// holds scrambled text, so nobody else can read it, including whoever runs the Firebase project.
// Alerts only work while the site is open: a red dot on the Chat tab and an optional sound.
// They never show what a message says.

const ADMINS=["corpzombie69@gmail.com","chonkdongersr@gmail.com"];
const LS_CHAT_SEEN="morphy-chat-seen",LS_CHAT_SOUND="morphy-chat-sound";

const F=()=>Store.fb;
const D=(...p)=>F().doc(Store.db,...p);
const C=(...p)=>F().collection(Store.db,...p);
const ms=t=>t&&t.toMillis?t.toMillis():0;
const TE=new TextEncoder(),TD=new TextDecoder();
const b64=buf=>{let s="";const a=new Uint8Array(buf);for(let i=0;i<a.length;i++)s+=String.fromCharCode(a[i]);return btoa(s);};
const unb64=str=>Uint8Array.from(atob(str),c=>c.charCodeAt(0));

function el(tag,props,...kids){
  const e=document.createElement(tag);
  if(props)for(const [k,v] of Object.entries(props)){
    if(v===false||v==null)continue;
    if(k==="class")e.className=v;else if(k==="text")e.textContent=v;
    else if(k.startsWith("on"))e[k]=v;else e.setAttribute(k,v===true?"":v);
  }
  for(const k of kids.flat())if(k!=null&&k!==false)e.appendChild(typeof k==="string"?document.createTextNode(k):k);
  return e;
}
function when(t){
  const x=ms(t);if(!x)return "";
  const d=new Date(x),time=d.toLocaleTimeString([],{hour:"numeric",minute:"2-digit"});
  return d.toDateString()===new Date().toDateString()?time:d.toLocaleDateString([],{month:"short",day:"numeric"})+", "+time;
}
// A button that needs a second click within 4 seconds before it acts.
function twoStep(btn,label,ask,fn){
  let armed=false,t;
  btn.onclick=async()=>{
    if(!armed){armed=true;btn.textContent=ask;t=setTimeout(()=>{armed=false;btn.textContent=label;},4000);return;}
    clearTimeout(t);btn.disabled=true;
    try{await fn();}catch(e){btn.disabled=false;armed=false;btn.textContent=label;}
  };
}

// Passphrase maker: random moves from Morphy's three games on the study shelf, using the browser's secure randomizer.
function randIndex(n){const lim=Math.floor(4294967296/n)*n,a=new Uint32Array(1);do{crypto.getRandomValues(a);}while(a[0]>=lim);return a[0]%n;}
function randomMoves(n){
  const pool=[...new Set(MORPHY_GAMES.flatMap(g=>builtinRecord(g).sans))];
  return Array.from({length:n},()=>pool[randIndex(pool.length)]).join(" ");
}

// Keeps a person's unlocked private-chat key on this device, if they ticked "Remember".
// The key is stored so it can be used but never read back out.
const KeyDB={
  open(){return new Promise((res,rej)=>{const r=indexedDB.open("morphy-keys",1);r.onupgradeneeded=()=>r.result.createObjectStore("k");r.onsuccess=()=>res(r.result);r.onerror=()=>rej(r.error);});},
  async get(id){try{const db=await this.open();return await new Promise(res=>{const q=db.transaction("k").objectStore("k").get(id);q.onsuccess=()=>res(q.result||null);q.onerror=()=>res(null);});}catch(e){return null;}},
  async put(id,v){try{const db=await this.open();await new Promise(res=>{const t=db.transaction("k","readwrite");t.objectStore("k").put(v,id);t.oncomplete=res;t.onerror=res;});}catch(e){}},
  async del(id){try{const db=await this.open();await new Promise(res=>{const t=db.transaction("k","readwrite");t.objectStore("k").delete(id);t.oncomplete=res;t.onerror=res;});}catch(e){}}
};

// Locking and unlocking private messages.
// Each person has a key pair. The public half sits on their member record so others can
// lock messages to them. The private half is stored in their own account, itself locked
// with their passphrase, so it's only usable on a device where they've typed the passphrase.
const E2E={
  priv:null,shared:{},
  async passKey(pass,salt){
    const base=await crypto.subtle.importKey("raw",TE.encode(pass),"PBKDF2",false,["deriveKey"]);
    return crypto.subtle.deriveKey({name:"PBKDF2",salt,iterations:310000,hash:"SHA-256"},base,{name:"AES-GCM",length:256},false,["encrypt","decrypt"]);
  },
  importPriv(jwk){return crypto.subtle.importKey("jwk",jwk,{name:"ECDH",namedCurve:"P-256"},false,["deriveKey"]);},
  async setup(pass,remember){
    const kp=await crypto.subtle.generateKey({name:"ECDH",namedCurve:"P-256"},true,["deriveKey"]);
    const privJwk=await crypto.subtle.exportKey("jwk",kp.privateKey),pubJwk=await crypto.subtle.exportKey("jwk",kp.publicKey);
    const salt=crypto.getRandomValues(new Uint8Array(16)),iv=crypto.getRandomValues(new Uint8Array(12));
    const ct=await crypto.subtle.encrypt({name:"AES-GCM",iv},await this.passKey(pass,salt),TE.encode(JSON.stringify(privJwk)));
    const pub=JSON.stringify({kty:pubJwk.kty,crv:pubJwk.crv,x:pubJwk.x,y:pubJwk.y});
    await F().setDoc(D("users",Store.uid,"keys","private-chat"),{salt:b64(salt),iv:b64(iv),ct:b64(ct),pub});
    await F().updateDoc(D("members",Store.uid),{pub});
    this.priv=await this.importPriv(privJwk);this.shared={};
    if(remember)await KeyDB.put(Store.uid,this.priv);else await KeyDB.del(Store.uid);
  },
  async unlock(pass,remember){
    const d=await F().getDoc(D("users",Store.uid,"keys","private-chat"));
    if(!d.exists())throw new Error("nokey");
    const k=d.data();let plain;
    try{plain=await crypto.subtle.decrypt({name:"AES-GCM",iv:unb64(k.iv)},await this.passKey(pass,unb64(k.salt)),unb64(k.ct));}
    catch(e){throw new Error("badpass");}
    this.priv=await this.importPriv(JSON.parse(TD.decode(plain)));this.shared={};
    if(remember)await KeyDB.put(Store.uid,this.priv);
  },
  async restore(){const k=await KeyDB.get(Store.uid);this.priv=k||null;this.shared={};},
  async lock(){this.priv=null;this.shared={};await KeyDB.del(Store.uid);},
  async keyFor(uid,pub){
    const id=uid+"|"+pub;if(this.shared[id])return this.shared[id];
    const pk=await crypto.subtle.importKey("jwk",JSON.parse(pub),{name:"ECDH",namedCurve:"P-256"},false,[]);
    return this.shared[id]=await crypto.subtle.deriveKey({name:"ECDH",public:pk},this.priv,{name:"AES-GCM",length:256},false,["encrypt","decrypt"]);
  },
  async seal(text,uid,pub){
    const iv=crypto.getRandomValues(new Uint8Array(12));
    const ct=await crypto.subtle.encrypt({name:"AES-GCM",iv},await this.keyFor(uid,pub),TE.encode(text));
    return {iv:b64(iv),ct:b64(ct)};
  },
  async open(m,uid,pub){
    try{return TD.decode(await crypto.subtle.decrypt({name:"AES-GCM",iv:unb64(m.iv)},await this.keyFor(uid,pub),unb64(m.ct)));}
    catch(e){return null;}
  }
};

const Chat={
  state:"loading",view:"group",peer:null,forgot:false,isAdmin:false,
  me:null,members:{},group:[],dmMeta:{},dmMsgs:[],dmCache:{},bannedList:[],invite:null,
  unsub:[],dmWatch:{},dmUnsub:null,seen:{},key:null,ac:null,

  stop(){
    for(const u of this.unsub)try{u();}catch(e){}
    for(const u of Object.values(this.dmWatch))try{u();}catch(e){}
    this.unsub=[];this.dmWatch={};this.closeDm();
    this.members={};this.group=[];this.dmMeta={};this.dmCache={};this.bannedList=[];this.invite=null;this.me=null;
    E2E.priv=null;E2E.shared={};
  },
  async start(){
    this.stop();this.forgot=false;
    if(!Store.configured){this.state="off";return this.render();}
    if(!Store.cloud){this.state="signin";return this.render();}
    this.isAdmin=ADMINS.includes((Store.email||"").toLowerCase());
    this.seen=lsGet(LS_CHAT_SEEN+":"+Store.uid,{});
    this.state="loading";this.render();
    try{
      const m=await F().getDoc(D("members",Store.uid));
      if(m.exists()){this.me=m.data();this.state="member";}
      else{
        let b=false;try{b=(await F().getDoc(D("banned",Store.uid))).exists();}catch(e){}
        this.state=b?"banned":"join";
      }
    }catch(e){this.state="error";}
    if(this.state==="member")await this.listen();
    this.render();
  },
  async listen(){
    const {onSnapshot,query,orderBy,limit,getDoc}=F();
    await E2E.restore();
    this.unsub.push(onSnapshot(C("members"),snap=>{
      const m={};snap.forEach(d=>m[d.id]=d.data());this.members=m;
      if(!m[Store.uid]){this.kicked();return;}
      this.me=m[Store.uid];this.watchDms();this.render();
    },e=>this.lost(e)));
    let first=true;
    this.unsub.push(onSnapshot(query(C("group"),orderBy("at","desc"),limit(150)),snap=>{
      const before=this.group.length?this.group[this.group.length-1].id:null;
      this.group=snap.docs.map(d=>({id:d.id,...d.data({serverTimestamps:"estimate"})})).reverse();
      const newest=this.group[this.group.length-1];
      if(first&&this.seen.group==null){this.seen.group=newest?ms(newest.at):0;this.saveSeen();}
      if(!first&&newest&&newest.id!==before&&newest.uid!==Store.uid&&!(this.viewing()&&this.view==="group"))this.ping();
      first=false;this.markSeen();this.render();
    },e=>this.lost(e)));
    if(this.isAdmin){
      try{const d=await getDoc(D("config","invite"));this.invite=d.exists()?d.data().code:null;}catch(e){}
      this.unsub.push(onSnapshot(C("banned"),snap=>{this.bannedList=snap.docs.map(d=>({id:d.id,...d.data()}));this.render();},()=>{}));
    }
  },
  pair(uid){return [Store.uid,uid].sort().join("_");},
  // One small watcher per person, saying when the last private message between us was sent and by whom.
  watchDms(){
    for(const uid of Object.keys(this.dmWatch))if(!this.members[uid]){this.dmWatch[uid]();delete this.dmWatch[uid];delete this.dmMeta[uid];}
    for(const uid of Object.keys(this.members)){
      if(uid===Store.uid||this.dmWatch[uid])continue;
      let first=true;
      this.dmWatch[uid]=F().onSnapshot(D("dms",this.pair(uid)),d=>{
        const prev=this.dmMeta[uid],m=d.exists()?d.data({serverTimestamps:"estimate"}):null;
        this.dmMeta[uid]=m;
        if(first&&m&&this.seen[uid]==null){this.seen[uid]=ms(m.last);this.saveSeen();}
        const fresh=m&&m.lastFrom!==Store.uid&&(!prev||ms(prev.last)!==ms(m.last));
        if(!first&&fresh&&!(this.viewing()&&this.view==="private"&&this.peer===uid))this.ping();
        first=false;this.markSeen();this.render();
      },()=>{});
    }
  },
  kicked(){this.stop();this.state="banned";this.render();},
  lost(e){if(e&&e.code==="permission-denied")this.start();},

  // ----- unread markers and sound -----
  viewing(){const p=$("paneChat");return !!p&&!p.hidden&&document.visibilityState==="visible";},
  saveSeen(){if(Store.uid)lsSet(LS_CHAT_SEEN+":"+Store.uid,this.seen);},
  unread(){
    const g=this.group.filter(m=>m.uid!==Store.uid&&ms(m.at)>(this.seen.group||0)).length;
    const p=Object.entries(this.dmMeta).filter(([u,m])=>m&&m.lastFrom!==Store.uid&&ms(m.last)>(this.seen[u]||0)).map(([u])=>u);
    return {g,p};
  },
  markSeen(){
    if(this.state==="member"&&this.viewing()){
      if(this.view==="group"&&this.group.length){const t=ms(this.group[this.group.length-1].at);if(t>(this.seen.group||0)){this.seen.group=t;this.saveSeen();}}
      if(this.view==="private"&&this.peer){const m=this.dmMeta[this.peer],t=m?ms(m.last):0;if(t>(this.seen[this.peer]||0)){this.seen[this.peer]=t;this.saveSeen();}}
    }
    this.badge();
  },
  badge(){
    const u=this.state==="member"?this.unread():{g:0,p:[]},n=u.g+u.p.length;
    const t=$("tabChat");if(t)t.classList.toggle("dot",n>0);
    const g=$("cv_group"),p=$("cv_private");if(g)g.classList.toggle("dot",u.g>0);if(p)p.classList.toggle("dot",u.p.length>0);
    document.title=(n?"(•) ":"")+"Morphy's Gambit";
  },
  ping(){
    if(!lsGet(LS_CHAT_SOUND,true))return;
    try{
      const A=this.ac||(this.ac=new (window.AudioContext||window.webkitAudioContext)()),o=A.createOscillator(),g=A.createGain(),t=A.currentTime;
      o.type="sine";o.frequency.setValueAtTime(880,t);o.frequency.exponentialRampToValueAtTime(660,t+.15);
      g.gain.setValueAtTime(.0001,t);g.gain.exponentialRampToValueAtTime(.15,t+.02);g.gain.exponentialRampToValueAtTime(.0001,t+.4);
      o.connect(g).connect(A.destination);o.start(t);o.stop(t+.45);
    }catch(e){}
  },
  onShow(){this.markSeen();this.render();const b=$("chatMsgs");if(b)b.scrollTop=b.scrollHeight;},

  // ----- actions -----
  async join(name,code){
    const {writeBatch,serverTimestamp}=F(),b=writeBatch(Store.db);
    if(!this.isAdmin)b.set(D("joins",Store.uid),{code:code.trim().toLowerCase()});
    b.set(D("members",Store.uid),{name:name.trim().slice(0,30),joined:serverTimestamp()});
    await b.commit();
  },
  async sendGroup(text){
    const {addDoc,serverTimestamp}=F();
    await addDoc(C("group"),{uid:Store.uid,name:this.me.name,text:text.trim().slice(0,2000),at:serverTimestamp()});
  },
  async sendDm(uid,text){
    const p=this.members[uid];if(!p||!p.pub||!E2E.priv)throw new Error("cant");
    const s=await E2E.seal(text.trim().slice(0,2000),uid,p.pub),{addDoc,setDoc,serverTimestamp}=F();
    await addDoc(C("dms",this.pair(uid),"msgs"),{uid:Store.uid,iv:s.iv,ct:s.ct,at:serverTimestamp()});
    await setDoc(D("dms",this.pair(uid)),{last:serverTimestamp(),lastFrom:Store.uid});
  },
  openDm(uid){
    this.closeDm();this.peer=uid;this.view="private";
    const {onSnapshot,query,orderBy,limit}=F();
    this.dmUnsub=onSnapshot(query(C("dms",this.pair(uid),"msgs"),orderBy("at","desc"),limit(150)),async snap=>{
      const pub=(this.members[uid]||{}).pub,out=[];
      for(const d of snap.docs){
        const m=d.data({serverTimestamps:"estimate"});let t=this.dmCache[d.id];
        if(t===undefined&&pub&&E2E.priv){t=await E2E.open(m,uid,pub);if(t!==null)this.dmCache[d.id]=t;}
        out.push({id:d.id,uid:m.uid,at:m.at,text:t===undefined?null:t});
      }
      if(this.peer!==uid)return;
      this.dmMsgs=out.reverse();this.markSeen();this.render();
    },()=>{});
    this.render();this.markSeen();
  },
  closeDm(){if(this.dmUnsub){this.dmUnsub();this.dmUnsub=null;}this.peer=null;this.dmMsgs=[];},
  async removeMember(uid){
    const {writeBatch,serverTimestamp}=F(),b=writeBatch(Store.db);
    b.delete(D("members",uid));
    b.set(D("banned",uid),{name:(this.members[uid]||{}).name||"",at:serverTimestamp()});
    await b.commit();
  },

  // ----- drawing -----
  // The screen is rebuilt only when what's shown changes, so typing isn't lost when messages arrive.
  render(){
    const root=$("chatRoot");if(!root)return;
    const key=[this.state,this.view,this.peer,!!E2E.priv,!!(this.me&&this.me.pub),this.forgot,this.isAdmin].join("|");
    if(key!==this.key){this.key=key;root.innerHTML="";root.append(...this.build());}
    this.fill();this.badge();
  },
  card(title,...kids){return el("section",{class:"card"},el("h2",{text:title}),...kids);},
  build(){
    const c=(...a)=>[this.card(...a)];
    switch(this.state){
      case "off":return c("Chat",el("p",{text:"The chat isn't connected on this copy of the site."}));
      case "signin":return c("Chat",el("p",{text:"Sign in to chat with the group."}),el("div",{class:"row"},el("button",{class:"btn",text:"Sign in",onclick:()=>openSignIn("send")})));
      case "loading":return c("Chat",el("p",{class:"empty",text:"Opening the chat…"}));
      case "error":return c("Chat",el("p",{text:"The chat couldn't be reached. Check your connection, then reload the page. If it keeps happening, the chat's database rules may not be published yet."}));
      case "banned":return c("Chat",el("p",{text:"The admin has removed you from this chat."}));
      case "join":return [this.buildJoin()];
    }
    return this.buildMember();
  },
  buildJoin(){
    const name=el("input",{type:"text",id:"cjName",maxlength:"30",autocomplete:"nickname"});
    const code=el("input",{type:"text",id:"cjCode",maxlength:"60",autocomplete:"off",autocapitalize:"none"});
    const err=el("p",{class:"err",role:"alert"}),go=el("button",{class:"btn",text:"Join the chat"});
    go.onclick=async()=>{
      err.textContent="";
      if(!name.value.trim()){err.textContent="Type the name you want everyone to see.";return;}
      if(!this.isAdmin&&!code.value.trim()){err.textContent="Type the invite code.";return;}
      go.disabled=true;
      try{await this.join(name.value,code.value);await this.start();}
      catch(e){go.disabled=false;err.textContent=this.isAdmin?"That didn't work. Check your connection and try again.":"That invite code didn't work. Check the code and try again.";}
    };
    return this.card("Join the chat",
      el("p",{text:this.isAdmin?"You're an admin, so you don't need an invite code. Pick the name everyone will see.":"Pick the name everyone will see, and type the invite code you were given. Capital letters don't matter."}),
      el("label",{for:"cjName",text:"Your name"}),name,
      this.isAdmin?null:el("label",{for:"cjCode",text:"Invite code"}),this.isAdmin?null:code,
      el("div",{class:"row"},go),err);
  },
  buildMember(){
    const out=[],tabs=el("div",{class:"subtabs",role:"tablist","aria-label":"Chat sections"});
    for(const [v,label] of [["group","Group"],["private","Private"],["people","People"]]){
      const b=el("button",{role:"tab",id:"cv_"+v,"aria-selected":String(this.view===v),text:label});
      b.onclick=()=>{this.view=v;this.render();this.markSeen();const m=$("chatMsgs");if(m)m.scrollTop=m.scrollHeight;};
      tabs.appendChild(b);
    }
    out.push(tabs);
    const hasKeys=!!(this.me&&this.me.pub);
    if(this.view==="group"){
      out.push(el("section",{class:"card"},el("div",{class:"msgs",id:"chatMsgs"}),this.composer("Message everyone",t=>this.sendGroup(t))));
    }else if(this.view==="private"){
      if(!hasKeys||this.forgot)out.push(this.buildSetup(this.forgot&&hasKeys));
      else if(!E2E.priv)out.push(this.buildUnlock());
      else if(!this.peer){
        const lock=el("button",{class:"btn ghost",text:"Lock private chats on this device"});
        lock.onclick=async()=>{await E2E.lock();this.closeDm();this.render();};
        out.push(this.card("Private chats",
          el("p",{class:"small",text:"Only you and the other person can read these. Each message is locked on the sender's device before it's sent."}),
          el("ul",{class:"people",id:"pvList"}),el("div",{class:"row"},lock)));
      }else{
        const back=el("button",{class:"btn ghost",text:"← Back"});back.onclick=()=>{this.closeDm();this.render();};
        out.push(el("section",{class:"card"},
          el("div",{class:"pvhead"},back,el("h2",{id:"pvTitle"})),
          el("div",{class:"msgs",id:"chatMsgs"}),el("p",{class:"small",id:"pvNote"}),
          this.composer("Private message",t=>this.sendDm(this.peer,t))));
      }
    }else{
      out.push(this.card("In the chat",el("ul",{class:"people",id:"peopleList"})));
      const nm=el("input",{type:"text",id:"myName",maxlength:"30"});nm.value=(this.me&&this.me.name)||"";
      const nst=el("p",{class:"small"}),save=el("button",{class:"btn ghost",text:"Change my name"});
      save.onclick=async()=>{const v=nm.value.trim();if(!v)return;try{await F().updateDoc(D("members",Store.uid),{name:v.slice(0,30)});nst.textContent="Saved.";}catch(e){nst.textContent="That didn't save. Check your connection.";}};
      out.push(this.card("Your name",el("label",{for:"myName",text:"The name everyone sees"}),nm,el("div",{class:"row"},save),nst));
      const snd=el("input",{type:"checkbox",checked:lsGet(LS_CHAT_SOUND,true)});snd.onchange=()=>lsSet(LS_CHAT_SOUND,snd.checked);
      out.push(this.card("Alerts",
        el("p",{class:"small",text:"While the site is open, new messages put a red dot on the Chat tab. Alerts never show what a message says."}),
        el("label",{class:"tick"},snd," Play a sound for new messages")));
      if(this.isAdmin){
        const code=el("input",{type:"text",id:"invCode",maxlength:"60",autocapitalize:"none",autocomplete:"off"});code.value=this.invite||"";
        const st=el("p",{class:"small",text:this.invite?"":"No invite code is set yet, so nobody new can join."});
        const sv=el("button",{class:"btn",text:"Save invite code"});
        sv.onclick=async()=>{
          const v=code.value.trim().toLowerCase();if(v.length<3){st.textContent="Use at least 3 characters.";return;}
          try{await F().setDoc(D("config","invite"),{code:v});this.invite=v;code.value=v;st.textContent="Saved. New people need this code to join. People already in aren't affected.";}
          catch(e){st.textContent="That didn't save. Check your connection.";}
        };
        out.push(this.card("Admin: invite code",
          el("p",{class:"small",text:"Give this to friends over the phone. Changing it stops the old code working for anyone new. Capital letters don't matter."}),
          el("label",{for:"invCode",text:"Invite code"}),code,el("div",{class:"row"},sv),st));
        out.push(this.card("Admin: removed people",
          el("p",{class:"small",text:"Letting someone back in means they can join again with the invite code."}),
          el("ul",{class:"people",id:"bannedList"})));
      }
    }
    return out;
  },
  buildSetup(again){
    // A hidden username field and a real form let phones and browsers offer to save the passphrase.
    const form=el("form",{}),user=el("input",{type:"text",name:"username",autocomplete:"username",value:Store.email||"",readonly:true,style:"display:none"});
    const p1=el("input",{type:"password",id:"pk1",name:"new-password",autocomplete:"new-password"}),p2=el("input",{type:"password",id:"pk2",autocomplete:"new-password"});
    const rem=el("input",{type:"checkbox",checked:true}),err=el("p",{class:"err",role:"alert"});
    const label=again?"Make new passphrase":"Set up private chats",go=el("button",{type:"submit",class:"btn",text:label});
    let picked=0;
    const show=el("button",{type:"button",class:"btn ghost",text:"Show"});
    const setType=t=>{p1.type=t;p2.type=t;show.textContent=t==="text"?"Hide":"Show";};
    show.onclick=()=>setType(p1.type==="password"?"text":"password");
    const make=el("button",{type:"button",class:"btn ghost",text:"Make one for me"});
    const copy=el("button",{type:"button",class:"btn ghost",text:"Copy"});
    copy.onclick=async()=>{try{await navigator.clipboard.writeText(p1.value);copy.textContent="Copied";setTimeout(()=>copy.textContent="Copy",2000);}catch(e){}};
    // Picking moves by hand from Morphy's three games
    const picker=el("div",{class:"picker",hidden:true}),sel=el("select",{"aria-label":"Game to pick moves from"});
    for(const g of MORPHY_GAMES)sel.appendChild(el("option",{value:g.id,text:g.title}));
    const chips=el("div",{class:"chips"}),cnt=el("p",{class:"small"}),undo=el("button",{type:"button",class:"btn ghost",text:"Remove last move"});
    const count=()=>{cnt.textContent="Moves picked: "+picked+" of 10.";};
    const add=sn=>{p1.value=(p1.value.trim()?p1.value.trim()+" ":"")+sn;p2.value=p1.value;picked++;count();};
    undo.onclick=()=>{const w=p1.value.trim().split(/\s+/).filter(Boolean);w.pop();p1.value=w.join(" ");p2.value=p1.value;picked=Math.max(0,picked-1);count();};
    const drawChips=()=>{
      chips.innerHTML="";const r=builtinRecord(MORPHY_GAMES.find(g=>g.id===sel.value));
      r.sans.forEach((sn,k)=>{const c=el("button",{type:"button",text:(Math.floor(k/2)+1)+(k%2?"… ":". ")+sn});c.onclick=()=>add(sn);chips.appendChild(c);});
    };
    sel.onchange=drawChips;
    picker.append(el("label",{text:"Pick from"}),sel,el("p",{class:"small",text:"Scroll through the game and tap the moves you like, in any order."}),chips,el("div",{class:"row"},undo),cnt);
    const pick=el("button",{type:"button",class:"btn ghost",text:"Pick my own moves"});
    pick.onclick=()=>{picker.hidden=!picker.hidden;if(!picker.hidden){p1.value="";p2.value="";picked=0;setType("text");drawChips();count();}};
    make.onclick=()=>{const v=randomMoves(10);p1.value=v;p2.value=v;picked=0;picker.hidden=true;setType("text");};
    form.onsubmit=async e=>{
      e.preventDefault();err.textContent="";
      if(!picker.hidden&&picked<10){err.textContent="Pick at least 10 moves. You have "+picked+" so far.";return;}
      if(p1.value.length<8){err.textContent="Use at least 8 characters, or press Make one for me.";return;}
      if(p1.value!==p2.value){err.textContent="The two don't match.";return;}
      go.disabled=true;go.textContent="Setting up…";
      try{await E2E.setup(p1.value,rem.checked);this.forgot=false;this.dmCache={};this.me.pub=this.me.pub||"new";this.render();}
      catch(x){go.disabled=false;go.textContent=label;err.textContent="That didn't work. Check your connection and try again.";}
    };
    form.append(user,el("label",{for:"pk1",text:"Passphrase"}),p1,el("label",{for:"pk2",text:"Type it again"}),p2,
      el("div",{class:"row"},make,pick,show,copy),picker,
      el("label",{class:"tick"},rem," Remember it on this device"),el("div",{class:"row"},go));
    if(again){const cancel=el("button",{type:"button",class:"btn ghost",text:"Cancel"});cancel.onclick=()=>{this.forgot=false;this.render();};form.lastChild.appendChild(cancel);}
    form.append(err);
    const kids=[
      el("p",{text:"Pick a passphrase. It locks your private messages so only you and the person you're talking to can read them. Nobody else can, not even whoever runs the site."}),
      el("p",{text:"The easy way: press Make one for me, and you'll get 10 random moves from three of Morphy's famous games. Or pick the moves yourself, or type your own."}),
      el("p",{text:"If your phone or browser offers to save the password, say yes and it will fill it in for you later. If you lose it, nobody can get it back for you, and your old private messages stay locked for good."})];
    if(again)kids.push(el("p",{class:"err",text:"Starting over makes new locks. Private messages you've already sent or received won't open any more."}));
    kids.push(form);
    return this.card(again?"Start over with a new passphrase":"Set up private chats",...kids);
  },
  buildUnlock(){
    const form=el("form",{}),user=el("input",{type:"text",name:"username",autocomplete:"username",value:Store.email||"",readonly:true,style:"display:none"});
    const p=el("input",{type:"password",id:"pku",name:"password",autocomplete:"current-password"}),rem=el("input",{type:"checkbox",checked:true});
    const err=el("p",{class:"err",role:"alert"}),go=el("button",{type:"submit",class:"btn",text:"Unlock"});
    form.onsubmit=async e=>{
      e.preventDefault();err.textContent="";go.disabled=true;go.textContent="Unlocking…";
      try{await E2E.unlock(p.value,rem.checked);this.dmCache={};this.render();}
      catch(x){go.disabled=false;go.textContent="Unlock";err.textContent=x.message==="badpass"?"That passphrase isn't right.":"That didn't work. Check your connection and try again.";}
    };
    const over=el("button",{type:"button",class:"btn ghost",text:"I forgot it: start over"});over.onclick=()=>{this.forgot=true;this.render();};
    form.append(user,el("label",{for:"pku",text:"Passphrase"}),p,el("label",{class:"tick"},rem," Remember it on this device"),el("div",{class:"row"},go,over),err);
    return this.card("Unlock private chats",
      el("p",{text:"Your private chats are locked on this device. Type your passphrase to open them, or let your phone or browser fill it in."}),form);
  },
  composer(ph,send){
    const ta=el("textarea",{id:"chatText",rows:"2",maxlength:"2000",placeholder:ph,"aria-label":ph});
    const b=el("button",{class:"btn",text:"Send"}),err=el("p",{class:"err",role:"alert"});
    const go=async()=>{
      const t=ta.value;if(!t.trim()||b.disabled)return;
      b.disabled=true;err.textContent="";
      try{await send(t);ta.value="";}catch(e){err.textContent="That didn't send. Check your connection and try again.";}
      b.disabled=false;ta.focus();
    };
    b.onclick=go;ta.onkeydown=e=>{if(e.key==="Enter"&&!e.shiftKey){e.preventDefault();go();}};
    return el("div",{},el("div",{class:"composer"},ta,b),err);
  },
  fill(){
    if(this.state!=="member")return;
    const byName=(a,b)=>(a[1].name||"").localeCompare(b[1].name||"");
    const box=$("chatMsgs");
    if(box){
      const list=this.view==="group"?this.group:this.dmMsgs;
      const near=!box.dataset.n||box.scrollHeight-box.scrollTop-box.clientHeight<80;
      box.innerHTML="";
      if(!list.length)box.appendChild(el("p",{class:"empty",text:this.view==="group"?"No messages yet. Say hello.":"No messages yet."}));
      for(const m of list){
        const mine=m.uid===Store.uid;
        const who=mine?"You":this.view==="group"?((this.members[m.uid]||{}).name||m.name):((this.members[this.peer]||{}).name||"");
        const head=el("div",{},el("span",{class:"who",text:who}),el("span",{class:"when",text:when(m.at)}));
        if(this.view==="group"&&(mine||this.isAdmin)){
          const d=el("button",{class:"del",title:"Delete this message","aria-label":"Delete this message",text:"×"});
          twoStep(d,"×","Delete?",()=>F().deleteDoc(D("group",m.id)));head.appendChild(d);
        }
        const locked=m.text===null;
        box.appendChild(el("div",{class:"msg"+(mine?" mine":"")+(locked?" locked":"")},head,
          el("div",{class:"txt",text:locked?"This message can't be opened. It was locked with an older passphrase.":m.text})));
      }
      if(near)box.scrollTop=box.scrollHeight;
      box.dataset.n=String(list.length);
    }
    const pl=$("pvList");
    if(pl){
      pl.innerHTML="";
      const others=Object.entries(this.members).filter(([u])=>u!==Store.uid).sort(byName),un=this.unread().p;
      if(!others.length)pl.appendChild(el("li",{},el("p",{class:"empty",text:"Nobody else has joined yet."})));
      for(const [u,m] of others){
        const b=el("button",{class:"pbtn"},m.name,un.includes(u)?el("span",{class:"udot",title:"New message"}):null,
          m.pub?null:el("span",{class:"small",text:" (hasn't set up private chats yet)"}));
        b.onclick=()=>this.openDm(u);pl.appendChild(el("li",{},b));
      }
    }
    if($("pvTitle")){
      const p=this.members[this.peer];
      if(!p){this.closeDm();this.render();return;}
      $("pvTitle").textContent=p.name;
      $("pvNote").textContent=p.pub?"Only the two of you can read this.":p.name+" hasn't set up private chats yet, so you can't send them a private message until they do.";
      $("chatText").disabled=!p.pub;
    }
    const pp=$("peopleList");
    if(pp){
      pp.innerHTML="";
      for(const [u,m] of Object.entries(this.members).sort(byName)){
        const li=el("li",{},el("span",{text:m.name+(u===Store.uid?" (you)":"")}));
        if(this.isAdmin&&u!==Store.uid){const b=el("button",{class:"btn ghost",text:"Remove"});twoStep(b,"Remove","Really remove?",()=>this.removeMember(u));li.appendChild(b);}
        pp.appendChild(li);
      }
    }
    const bl=$("bannedList");
    if(bl){
      bl.innerHTML="";
      if(!this.bannedList.length)bl.appendChild(el("li",{},el("p",{class:"empty",text:"Nobody has been removed."})));
      for(const x of this.bannedList){
        const b=el("button",{class:"btn ghost",text:"Let back in"});
        twoStep(b,"Let back in","Really let back in?",()=>F().deleteDoc(D("banned",x.id)));
        bl.appendChild(el("li",{},el("span",{text:x.name||"(no name)"}),b));
      }
    }
  }
};
document.addEventListener("visibilitychange",()=>{if(Chat.state==="member")Chat.markSeen();});
window.Chat=Chat;
})();
