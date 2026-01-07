/*
 A very small IndexedDB wrapper for storing users.
 Each user record:
  { username: string (primary key), salt: base64 string, derivedKey: base64 string }
*/
const DB_NAME = 'realtime-registration-db';
const STORE = 'users';
let dbPromise = null;

export function openUserDB(){
  if(dbPromise) return dbPromise;
  dbPromise = new Promise((resolve, reject) => {
    const r = indexedDB.open(DB_NAME, 1);
    r.onupgradeneeded = () => {
      const db = r.result;
      if(!db.objectStoreNames.contains(STORE)){
        db.createObjectStore(STORE, { keyPath: 'username' });
      }
    };
    r.onsuccess = () => resolve(r.result);
    r.onerror = () => reject(r.error);
  });
  return dbPromise;
}

async function tx(storeName, mode='readonly'){
  const db = await openUserDB();
  const t = db.transaction(storeName, mode);
  return { store: t.objectStore(storeName), done: new Promise((res,rej)=>{t.oncomplete=res; t.onerror=()=>rej(t.error);}) };
}

export async function hasUser(username){
  const { store } = await tx(STORE);
  return new Promise((resolve, reject) => {
    const req = store.get(username);
    req.onsuccess = () => resolve(!!req.result);
    req.onerror = () => reject(req.error);
  });
}

export async function addUser(user){
  const { store } = await tx(STORE, 'readwrite');
  return new Promise((resolve,reject) => {
    const req = store.add(user);
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

export async function getUser(username){
  const { store } = await tx(STORE);
  return new Promise((resolve,reject) => {
    const req = store.get(username);
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}