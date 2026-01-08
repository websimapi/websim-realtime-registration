import { openUserDB, hasUser, addUser, getUser } from "./db.js";
import { derivePasswordHash, calculateHMAC } from "./crypto.js";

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
    
    // Store pending login challenges: clientId -> { username, challenge, timestamp }
    const loginChallenges = new Map();

    room.subscribePresenceUpdateRequests(async (updateRequest, fromClientId) => {
      try{
        // diagnostic: log every incoming update request on host
        console.log('[HOST] Received presence update request from', fromClientId, 'payload=', updateRequest);

        if(!updateRequest || !updateRequest.type) return;

        // REGISTRATION
        if(updateRequest.type === 'register'){
          const { username, salt, derivedKey } = updateRequest;
          if(!username || !salt || !derivedKey){
            room.send({ type: 'auth:response', echo: true, targetClientId: fromClientId, success: false, event: 'register', message: 'Invalid payload' });
            return;
          }
          const exists = await hasUser(username);
          if(exists){
            room.send({ type: 'auth:response', echo: true, targetClientId: fromClientId, success: false, event: 'register', message: 'Username taken' });
            return;
          }
          // Store the derivedKey. Host never sees password.
          await addUser({ username, salt, derivedKey });
          console.log('[HOST] Stored new user:', username);
          room.send({ type: 'auth:response', echo: true, targetClientId: fromClientId, success: true, event: 'register', message: 'Registration successful' });
        
        // LOGIN STEP 1: INITIALIZATION
        } else if(updateRequest.type === 'login-init'){
          const { username } = updateRequest;
          const user = await getUser(username);
          if(!user){
             room.send({ type: 'auth:response', echo: true, targetClientId: fromClientId, success: false, event: 'login', message: 'Unknown user' });
             return;
          }
          // Generate a random challenge (nonce)
          const challengeArr = crypto.getRandomValues(new Uint8Array(32));
          const challenge = arrayBufferToBase64(challengeArr.buffer);
          
          loginChallenges.set(fromClientId, { username, challenge, timestamp: Date.now() });
          setTimeout(() => loginChallenges.delete(fromClientId), 60000); // 1 min expiry
          
          // Send back salt and challenge
          console.log('[HOST] Sending login challenge to', fromClientId);
          room.send({ 
            type: 'auth:challenge', 
            echo: true, 
            targetClientId: fromClientId, 
            salt: user.salt, 
            challenge 
          });

        // LOGIN STEP 2: VERIFICATION (Challenge-Response)
        } else if(updateRequest.type === 'login-verify'){
          const { response } = updateRequest;
          const record = loginChallenges.get(fromClientId);
          
          if(!record){
            room.send({ type: 'auth:response', echo: true, targetClientId: fromClientId, success: false, event: 'login', message: 'Session expired' });
            return;
          }
          
          const { username, challenge } = record;
          const user = await getUser(username); 
          
          if(!user){
             room.send({ type: 'auth:response', echo: true, targetClientId: fromClientId, success: false, event: 'login', message: 'User not found' });
             return; 
          }

          // Verify HMAC: HMAC(storedKey, challenge) === response
          const expected = await calculateHMAC(user.derivedKey, challenge);
          
          if(expected === response){
            console.log('[HOST] Login verified for', username);
            room.send({ type: 'auth:response', echo: true, targetClientId: fromClientId, success: true, event: 'login', message: 'Login successful' });
          } else {
            console.log('[HOST] Login failed (bad signature) for', username);
            room.send({ type: 'auth:response', echo: true, targetClientId: fromClientId, success: false, event: 'login', message: 'Invalid credentials' });
          }
          
          loginChallenges.delete(fromClientId);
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

  // Login flow (Secure Challenge-Response):
  // 1) Client -> Host: 'login-init' { username }
  // 2) Host -> Client: 'auth:challenge' { salt, challenge }
  // 3) Client -> Host: 'login-verify' { response: HMAC(PBKDF2(pass, salt), challenge) }
  // 4) Host -> Client: 'auth:response' { success }
  
  let pendingLoginUsername = null;
  const originalOnMessage = room.onmessage;
  
  room.onmessage = (evt) => {
    if(originalOnMessage) originalOnMessage(evt);
    const d = evt.data;
    
    // Handle Challenge
    if(d && d.type === "auth:challenge" && d.targetClientId === room.clientId){
      handleLoginChallenge(d);
    }
  };

  async function handleLoginChallenge(data){
     const { salt, challenge } = data;
     const password = document.getElementById("log-password").value;
     
     if(!pendingLoginUsername || !password){
       return;
     }

     try {
       document.getElementById("log-note").textContent = "Computing proof...";
       // 1. Re-derive the auth key (shared secret)
       const derivedKey = await derivePasswordHash(password, salt);
       
       // 2. Sign the challenge (HMAC)
       const response = await calculateHMAC(derivedKey, challenge);
       
       // 3. Send back proof
       console.log('[CLIENT] Sending challenge response to', creatorClientId);
       room.requestPresenceUpdate(creatorClientId, { 
         type: 'login-verify', 
         response 
       });
       document.getElementById("log-note").textContent = "Verifying...";
     } catch(e) {
       console.error("Error processing challenge", e);
       document.getElementById("log-note").textContent = "Crypto error";
     }
  }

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
    
    pendingLoginUsername = username;
    
    try{
      console.log('[CLIENT] Initiating login for', username);
      room.requestPresenceUpdate(creatorClientId, { type: 'login-init', username });
      document.getElementById("log-note").textContent = "Requesting challenge...";
    } catch(err){
      console.error('[CLIENT] Failed to initiate login', err);
      document.getElementById("log-note").textContent = "Connection failed";
      pendingLoginUsername = null;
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