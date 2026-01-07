import { openUserDB, hasUser, addUser, getUser } from "./db.js";
import { derivePasswordHash } from "./crypto.js";

/*
  High level:
  - Use WebsimSocket to join a room (instantiated globally by environment).
  - Determine this page's creator (project owner) via window.websim.getCreator().
  - If this client is the creator (host) they accept registration/login requests via
    subscribePresenceUpdateRequests and store/verify users in IndexedDB.
  - Regular clients send requestPresenceUpdate to the creator's clientId with payloads:
    { type: 'register', username, salt, derivedKey }
    { type: 'login', username, salt, derivedKey } // salt here is computed client-side for comparison
  - Host responds by broadcasting an event 'auth:response' with targetClientId and result; clients only act when target matches them.
*/

export async function initApp(){
  // ensure DB exists (hosts will actually create users; clients don't need it)
  await openUserDB();

  const creator = await window.websim.getCreator();
  const creatorUsername = creator.username; // owner's username
  // store the creator's canonical clientId (if provided) as a fallback
  const creatorKnownClientId = creator.clientId || null;
  // will hold the connected creator's clientId when they are online
  let creatorClientId = null;

  const room = new WebsimSocket();
  await room.initialize();

  const statusEl = document.getElementById("creator-status");
  const localRoleEl = document.getElementById("local-role");
  const eventsLog = document.getElementById("events-log");

  function logEvent(text){
    eventsLog.textContent = text;
  }

  // update creator online status whenever peers change
  function updateCreatorStatus(){
    // Try to find any connected peer whose username matches the creator username.
    creatorClientId = null;
    for(const [clientId, peer] of Object.entries(room.peers || {})){
      if(peer && peer.username === creatorUsername){
        creatorClientId = clientId;
        break;
      }
    }
    // Fallback: if peer list didn't include the creator, use known creator clientId (e.g. when you're the host
    // or the environment exposed the creator clientId).
    if(!creatorClientId && creatorKnownClientId){
      creatorClientId = creatorKnownClientId;
    }
    // Also, if this client is the creator (clientId matches known creator id), ensure creatorClientId reflects that.
    if(room.clientId && creatorKnownClientId && room.clientId === creatorKnownClientId){
      creatorClientId = room.clientId;
    }

    const creatorPresent = !!creatorClientId && (creatorClientId === room.clientId || !!room.peers?.[creatorClientId]);
    statusEl.textContent = creatorPresent ? `Creator online` : `Creator offline`;
    statusEl.className = creatorPresent ? "creator-online" : "creator-offline";
    localRoleEl.textContent = room.clientId === creatorClientId ? "You are the creator (host)." : "You are a visitor.";
  }

  updateCreatorStatus();
  const unsubPresence = room.subscribePresence(() => updateCreatorStatus());
  room.onmessage = (evt) => {
    // listen for host responses
    const d = evt.data;
    if(d && d.type === "auth:response" && d.targetClientId === room.clientId){
      // show message to user
      if(d.success){
        if(d.event === 'register') {
          document.getElementById("reg-note").textContent = "Registered ✓";
        } else if(d.event === 'login') {
          document.getElementById("log-note").textContent = "Login success ✓";
        }
        logEvent(d.message || "Success");
      } else {
        if(d.event === 'register') {
          document.getElementById("reg-note").textContent = d.message;
        } else if(d.event === 'login') {
          document.getElementById("log-note").textContent = d.message;
        }
        logEvent(d.message || "Failed");
      }
    }
  };

  // If this client is the creator, start host handler
  if(room.clientId === creatorClientId){
    document.getElementById("local-role").textContent = "Host: validating and storing registrations locally.";
    room.subscribePresenceUpdateRequests(async (updateRequest, fromClientId) => {
      try{
        // diagnostic: log every incoming update request on host
        console.log('[HOST] Received presence update request from', fromClientId, 'payload=', updateRequest);

        if(!updateRequest || !updateRequest.type) return;
        if(updateRequest.type === 'register'){
          const { username, salt, derivedKey } = updateRequest;
          if(!username || !salt || !derivedKey){
            console.log('[HOST] Invalid registration payload from', fromClientId, updateRequest);
            room.send({ type: 'auth:response', echo: false, targetClientId: fromClientId, success: false, event: 'register', message: 'Invalid registration payload' });
            return;
          }
          const exists = await hasUser(username);
          if(exists){
            console.log('[HOST] Registration failed - username exists:', username);
            room.send({ type: 'auth:response', echo: false, targetClientId: fromClientId, success: false, event: 'register', message: 'Username already taken' });
            return;
          }
          await addUser({ username, salt, derivedKey });
          console.log('[HOST] Stored new user:', username);
          room.send({ type: 'auth:response', echo: false, targetClientId: fromClientId, success: true, event: 'register', message: 'Registration successful' });
        } else if(updateRequest.type === 'login'){
          const { username, salt, derivedKey } = updateRequest;
          if(!username || !salt || !derivedKey){
            console.log('[HOST] Invalid login payload from', fromClientId, updateRequest);
            room.send({ type: 'auth:response', echo: false, targetClientId: fromClientId, success: false, event: 'login', message: 'Invalid login payload' });
            return;
          }
          const user = await getUser(username);
          if(!user){
            console.log('[HOST] Login attempt for unknown user:', username);
            room.send({ type: 'auth:response', echo: false, targetClientId: fromClientId, success: false, event: 'login', message: 'Unknown username' });
            return;
          }
          // NOTE: full verification happens by comparing derivedKey values sent by client after using host's salt.
          const ok = user.derivedKey === derivedKey;
          console.log('[HOST] Login verification for', username, 'result=', ok);
          room.send({ type: 'auth:response', echo: false, targetClientId: fromClientId, success: ok, event: 'login', message: ok ? 'Login successful' : 'Invalid credentials' });
        } else if(updateRequest.type === 'get-salt'){
          const { username } = updateRequest;
          const user = await getUser(username);
          const salt = user ? user.salt : null;
          console.log('[HOST] Salt request for', username, 'found=', !!salt);
          room.send({ type: 'auth:response', echo: false, targetClientId: fromClientId, success: !!salt, event: 'get-salt', salt, message: salt ? 'Salt delivered' : 'No such user' });
        }
      } catch (err){
        console.error('[HOST] Error handling presence update request:', err);
        room.send({ type: 'auth:response', echo: false, targetClientId: fromClientId, success: false, message: 'Host error' });
      }
    });
  }

  // UI handlers for non-host clients and also host (host can register locally by using UI too — but host will still go through the same request mechanism; since requestPresenceUpdate targets creator and host === creator, the host handler will receive requests from itself as well — that's fine).
  const regBtn = document.getElementById("reg-submit");
  const logBtn = document.getElementById("log-submit");

  regBtn.addEventListener("click", async () => {
    clearNotes();
    if(!creatorClientId){
      document.getElementById("reg-note").textContent = "Creator offline — registration unavailable";
      return;
    }
    const username = document.getElementById("reg-username").value.trim();
    const password = document.getElementById("reg-password").value;
    if(!username || !password){
      document.getElementById("reg-note").textContent = "Missing username or password";
      return;
    }
    // client creates salt and derivedKey (PBKDF2)
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const saltB64 = arrayBufferToBase64(salt.buffer);
    const derivedKey = await derivePasswordHash(password, saltB64);
    // send register request to creator
    try{
      console.log('[CLIENT] Sending register request to', creatorClientId, { username, salt: saltB64 });
      room.requestPresenceUpdate(creatorClientId, { type: 'register', username, salt: saltB64, derivedKey });
      document.getElementById("reg-note").textContent = "Registration request sent — waiting for host...";
    } catch(e){
      console.error('[CLIENT] Failed to send register request', e);
      document.getElementById("reg-note").textContent = "Failed to send request";
    }
  });

  // Login flow:
  // 1) client requests salt for username (get-salt)
  // 2) host responds with salt via auth:response event (event==='get-salt')
  // 3) client derives key with returned salt + entered password and sends 'login' request with derivedKey
  // 4) host compares derivedKey against stored derivedKey and responds auth:response (event==='login')
  let pendingSaltRequest = null;
  room.addEventListener = room.addEventListener || (()=>{}); // noop if missing

  // Listen for 'get-salt' responses (they will come via room.onmessage above)
  const originalOnMessage = room.onmessage;
  room.onmessage = (evt) => {
    if(originalOnMessage) originalOnMessage(evt);
    const d = evt.data;
    if(d && d.type === "auth:response" && d.targetClientId === room.clientId && d.event === 'get-salt'){
      if(d.success && d.salt){
        // resume login by deriving and sending login request
        const username = pendingSaltRequest;
        pendingSaltRequest = null;
        const pwd = document.getElementById("log-password").value;
        derivePasswordHash(pwd, d.salt).then(derivedKey => {
          try{
            console.log('[CLIENT] Derived login key for', username, '; sending login request to', creatorClientId);
            room.requestPresenceUpdate(creatorClientId, { type: 'login', username, derivedKey, salt: d.salt });
            document.getElementById("log-note").textContent = "Login request sent — waiting for host...";
          }catch(err){
            console.error('[CLIENT] Failed to send login request', err);
            document.getElementById("log-note").textContent = "Failed to send login request";
          }
        });
      } else {
        document.getElementById("log-note").textContent = d.message || "No such user";
        pendingSaltRequest = null;
      }
    }
  };

  logBtn.addEventListener("click", async () => {
    clearNotes();
    if(!creatorClientId){
      document.getElementById("log-note").textContent = "Creator offline — login unavailable";
      return;
    }
    const username = document.getElementById("log-username").value.trim();
    const password = document.getElementById("log-password").value;
    if(!username || !password){
      document.getElementById("log-note").textContent = "Missing username or password";
      return;
    }
    // start by requesting salt from host
    pendingSaltRequest = username;
    try{
      console.log('[CLIENT] Requesting salt for', username, 'from', creatorClientId);
      room.requestPresenceUpdate(creatorClientId, { type: 'get-salt', username });
      document.getElementById("log-note").textContent = "Requested salt from host...";
    } catch(err){
      console.error('[CLIENT] Failed to request salt', err);
      document.getElementById("log-note").textContent = "Failed to request salt";
      pendingSaltRequest = null;
    }
  });

  function clearNotes(){
    document.getElementById("reg-note").textContent = "";
    document.getElementById("log-note").textContent = "";
  }

  // Utility for base64
  function arrayBufferToBase64(buf){
    const bin = String.fromCharCode(...new Uint8Array(buf));
    return btoa(bin);
  }
}