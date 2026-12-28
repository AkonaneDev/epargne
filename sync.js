"use strict";
/* Synchronisation Dropbox (OAuth PKCE : aucun secret dans le code).
   Le navigateur garde une copie locale ; Dropbox contient le fichier de référence. */
const DROPBOX_APP_KEY = "zpg3522f128wz21";            // identifiant public de l'application Dropbox
const FICHIER = "/epargne.json";       // dans Applications/<nom de l'appli>/
const CLE_JETON = "epargne_dropbox", CLE_PKCE = "epargne_pkce";
const API = "https://api.dropboxapi.com", CONTENU = "https://content.dropboxapi.com";

const lire = k => { try{ return JSON.parse(localStorage.getItem(k)); }catch(e){ return null; } };
const retour = () => location.origin + location.pathname.replace(/index\.html$/,"");
const connecte = () => !!(lire(CLE_JETON)||{}).refresh;
class ErreurAuth extends Error{}

let etatSync = {t:"",c:"var(--axis)"};
function etat(t,c){ etatSync={t,c:c||"var(--axis)"}; renderSync(); }
function renderSync(){
  const on=connecte();
  const t = on ? (etatSync.t||"Dropbox connecté") : (etatSync.t||"Dropbox non connecté : données sur cet appareil seulement");
  document.querySelectorAll(".etatSync").forEach(e=>e.innerHTML=`<span class="badge"><span class="dot" style="background:${etatSync.c}"></span>${esc(t)}</span>`);
  document.querySelectorAll(".siDeco").forEach(e=>e.hidden=on);
  document.querySelectorAll(".siCo").forEach(e=>e.hidden=!on);
}

/* ---------- connexion ---------- */
const b64url = buf => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/,"");
async function connecter(){
  if(!DROPBOX_APP_KEY){ etat("Clé Dropbox pas encore configurée","var(--crit)"); return; }
  const verif=b64url(crypto.getRandomValues(new Uint8Array(48))), state=b64url(crypto.getRandomValues(new Uint8Array(16)));
  const defi=b64url(await crypto.subtle.digest("SHA-256",new TextEncoder().encode(verif)));
  localStorage.setItem(CLE_PKCE,JSON.stringify({verif,state}));
  location.href="https://www.dropbox.com/oauth2/authorize?"+new URLSearchParams({client_id:DROPBOX_APP_KEY,response_type:"code",
    code_challenge:defi,code_challenge_method:"S256",token_access_type:"offline",redirect_uri:retour(),state});
}
async function demanderJeton(params){
  const r=await fetch(API+"/oauth2/token",{method:"POST",body:new URLSearchParams({client_id:DROPBOX_APP_KEY,...params})});
  if(r.status===400||r.status===401) throw new ErreurAuth("jeton refusé");
  if(!r.ok) throw new Error("Dropbox "+r.status);
  const j=await r.json(), ancien=lire(CLE_JETON)||{};
  localStorage.setItem(CLE_JETON,JSON.stringify({refresh:j.refresh_token||ancien.refresh,access:j.access_token,exp:Date.now()+(j.expires_in-120)*1000}));
  return j.access_token;
}
async function finirConnexion(){
  const q=new URLSearchParams(location.search);
  if(!q.has("state")) return;
  const p=lire(CLE_PKCE); localStorage.removeItem(CLE_PKCE);
  history.replaceState(null,"",retour());
  if(!q.has("code")){ etat("Connexion Dropbox annulée","var(--warn)"); return; }
  if(!p||p.state!==q.get("state")){ etat("Connexion Dropbox à refaire","var(--crit)"); return; }
  try{ await demanderJeton({grant_type:"authorization_code",code:q.get("code"),code_verifier:p.verif,redirect_uri:retour()}); etat(""); }
  catch(e){ etat("Connexion Dropbox refusée, réessaie","var(--crit)"); }
}
async function deconnecter(){
  if(META.dirty && !confirm("Des modifications ne sont pas encore envoyées à Dropbox. Déconnecter quand même ? Elles resteront sur cet appareil.")) return;
  try{ await appel(API+"/2/auth/token/revoke",{}); }catch(e){}
  localStorage.removeItem(CLE_JETON); etat("");
}

/* ---------- appels ---------- */
async function appel(url,{arg,json,corps}={},essai=0){
  const j=lire(CLE_JETON)||{}; if(!j.refresh) throw new ErreurAuth("non connecté");
  const acces = j.access && j.exp>Date.now() && !essai ? j.access : await demanderJeton({grant_type:"refresh_token",refresh_token:j.refresh});
  const h={Authorization:"Bearer "+acces};
  if(arg) h["Dropbox-API-Arg"]=JSON.stringify(arg);
  if(json) h["Content-Type"]="application/json"; else if(corps!=null) h["Content-Type"]="application/octet-stream";
  const r=await fetch(url,{method:"POST",headers:h,body:json?JSON.stringify(json):corps,keepalive:corps!=null&&corps.length<30000,cache:"no-store"});
  if(r.status===401){
    const t=await r.text();
    if(t.includes("missing_scope")) throw new Error("Autorisations Dropbox manquantes (files.content.read / write)");
    if(!essai) return appel(url,{arg,json,corps},1);
    throw new ErreurAuth("accès refusé");
  }
  return r;
}
async function infosDistantes(){
  const r=await appel(API+"/2/files/get_metadata",{json:{path:FICHIER}});
  if(r.ok) return r.json();
  const t=await r.text(); if(r.status===409&&t.includes("not_found")) return null;
  throw new Error("Dropbox "+r.status);
}
async function telecharger(rev){
  const r=await appel(CONTENU+"/2/files/download",{arg:{path:"rev:"+rev}});
  if(!r.ok) throw new Error("Dropbox "+r.status);
  const d=await r.json(); if(!valide(d)) throw new Error("Le fichier Dropbox est illisible");
  return d;
}
async function deposer(chemin,contenu,mode){
  return appel(CONTENU+"/2/files/upload",{arg:{path:chemin,mode,autorename:false,mute:true,strict_conflict:true},corps:contenu});
}
/* envoie D ; rev = version que l'on remplace (null : le fichier n'existe pas) */
async function envoyer(rev){
  const n=META.n, r=await deposer(FICHIER,JSON.stringify(D,null,1),rev?{".tag":"update",update:rev}:{".tag":"add"});
  if(r.status===409&&(await r.text()).includes("conflict")){ encore=true; return; } // modifié entre-temps : on recommence
  if(!r.ok) throw new Error("Dropbox "+r.status);
  META.rev=(await r.json()).rev;
  if(META.n===n) META.dirty=false; else encore=true;
  ecrireLocal();
}
function adopter(d,rev){ D=migrer(d); META.rev=rev; META.dirty=false; META.n++; ecrireLocal(); afficherTout(); }

/* ---------- synchronisation ---------- */
let enCours=false, encore=false, minuterie=null;
function planifierSync(ms=400){ clearTimeout(minuterie); if(connecte()){ etat("Envoi en attente…","var(--warn)"); minuterie=setTimeout(sync,ms); } else renderSync(); }
async function sync(){
  clearTimeout(minuterie);
  if(!connecte()){ renderSync(); return; }
  if(enCours){ encore=true; return; }
  enCours=true; let tours=0;
  try{
    etat("Synchronisation…");
    do{ encore=false; await unTour(); }while(encore && ++tours<5);
    if(encore) throw new Error("synchronisation instable");
    etat(D?"À jour dans Dropbox":"Dropbox connecté, aucune donnée pour l'instant","var(--good)");
  }catch(e){
    if(e instanceof ErreurAuth){ localStorage.removeItem(CLE_JETON); etat("Connexion Dropbox expirée : reconnecte-toi","var(--crit)"); }
    else if(e instanceof TypeError) etat(META.dirty?"Hors ligne : sera envoyé plus tard":"Hors ligne : dernière copie affichée","var(--warn)");
    else etat(e.message,"var(--crit)");
  }finally{ enCours=false; }
}
async function unTour(){
  const m=await infosDistantes();
  if(!m){ if(D) await envoyer(null); return; }
  if(m.rev===META.rev){ if(META.dirty) await envoyer(m.rev); return; }
  const n=META.n, d=await telecharger(m.rev);
  if(META.n!==n){ encore=true; return; }
  if(!D || (META.rev && !META.dirty) || JSON.stringify(d)===JSON.stringify(D)){ adopter(d,m.rev); return; }
  // les deux côtés ont changé : c'est l'utilisateur qui choisit, rien n'est perdu
  if(await choisir(d,m)==="local"){ await envoyer(m.rev); return; }
  const r=await deposer("/epargne-copie-"+new Date().toISOString().slice(0,19).replace(/:/g,"-")+".json",JSON.stringify(D,null,1),{".tag":"add"});
  if(!r.ok) throw new Error("Copie de sécurité impossible : rien n'a été remplacé");
  adopter(d,m.rev);
}
function choisir(d,m){
  const dernier=x=>{ const s=[...x.saisies].sort((a,b)=>a.mois<b.mois?-1:1).at(-1); return `${x.saisies.length} saisie(s), dernière : ${ymLab(s.mois)}`; };
  const dlg=document.getElementById("conflit");
  document.getElementById("cfDistant").textContent=dernier(d)+", enregistrée le "+new Date(m.server_modified).toLocaleString("fr-FR");
  document.getElementById("cfLocal").textContent=dernier(D);
  dlg.oncancel=e=>e.preventDefault();
  dlg.showModal();
  return new Promise(ok=>dlg.querySelectorAll("button").forEach(b=>b.onclick=()=>{ dlg.close(); ok(b.value); }));
}
