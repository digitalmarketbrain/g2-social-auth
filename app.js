"use strict";
// This is a publishable API key, not a privileged key. Never include secret keys or Meta tokens here.
const API="https://zxwaxylnqsahbmrbdhkh.supabase.co/auth/v1";
const KEY="sb_publishable_TYgJibvuHPbKOJYc0jLmFA__TT7Vxgr";
const CALLBACK="https://digitalmarketbrain.github.io/g2-social-auth/";
const STORAGE="g2-social-auth-pkce-v1";
const $=id=>document.getElementById(id);
const params=new URLSearchParams(location.search);
let authorizationId=params.get("authorization_id");
let accessToken=null;
let currentDetails=null;
const validId=v=>typeof v==="string"&&/^[A-Za-z0-9_-]{1,256}$/.test(v);
function msg(text,error=false){$("message").textContent=text;$("message").classList.toggle("error",error);}
function b64url(bytes){return btoa(String.fromCharCode(...bytes)).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/,"");}
function trustedRedirect(value){
  try{
    const u=new URL(value);
    return u.protocol==="https:"&&u.hostname==="chatgpt.com"&&!u.username&&!u.password&&!u.port&&
      (u.pathname==="/connector_platform_oauth_redirect"||/^\/connector\/oauth\/[A-Za-z0-9_-]+\/?$/.test(u.pathname));
  }catch{return false;}
}
async function api(path,{method="GET",body,token}={}){
  const headers={apikey:KEY,Accept:"application/json"};
  if(body!==undefined)headers["Content-Type"]="application/json";
  if(token)headers.Authorization="Bearer "+token;
  const res=await fetch(API+path,{method,headers,body:body===undefined?undefined:JSON.stringify(body),credentials:"omit",cache:"no-store",redirect:"error",referrerPolicy:"no-referrer",signal:AbortSignal.timeout(20000)});
  const data=await res.json();
  if(!res.ok)throw new Error("Solicitação não confirmada pelo Supabase ("+res.status+").");
  return data;
}
function redirectBack(value){
  if(!trustedRedirect(value))throw new Error("Destino não reconhecido. Reinicie a conexão pelo ChatGPT.");
  accessToken=null;currentDetails=null;sessionStorage.removeItem(STORAGE);
  location.replace(value);
}
async function loadConsent(){
  const details=await api("/oauth/authorizations/"+encodeURIComponent(authorizationId),{token:accessToken});
  if(details.redirect_url&&!details.authorization_id){
    if(!trustedRedirect(details.redirect_url))throw new Error("Destino não reconhecido.");
    msg("Esta autorização já foi concedida. Retornando ao ChatGPT.");
    redirectBack(details.redirect_url);return;
  }
  if(details.authorization_id!==authorizationId||!trustedRedirect(details.redirect_uri)||!details.client?.id)
    throw new Error("Solicitação não reconhecida. Volte ao ChatGPT.");
  currentDetails=details;
  $("client").textContent=details.client.name||"Cliente OAuth identificado";
  $("scopes").textContent=typeof details.scope==="string"?details.scope:"Não informado";
  $("destination").textContent=new URL(details.redirect_uri).origin;
  $("login").hidden=true;$("consent").hidden=false;
  msg("Revise a solicitação antes de autorizar.");
}
$("login").addEventListener("submit",async e=>{
  e.preventDefault();if(!validId(authorizationId))return;
  $("send").disabled=true;
  try{
    const verifier=b64url(crypto.getRandomValues(new Uint8Array(48)));
    const challenge=b64url(new Uint8Array(await crypto.subtle.digest("SHA-256",new TextEncoder().encode(verifier))));
    sessionStorage.setItem(STORAGE,JSON.stringify({verifier,authorizationId,expires:Date.now()+3600000}));
    await api("/otp?redirect_to="+encodeURIComponent(CALLBACK),{method:"POST",body:{email:$("email").value.trim(),create_user:false,code_challenge:challenge,code_challenge_method:"s256"}});
    $("email").value="";
    msg("Se o e-mail estiver autorizado, o Supabase enviará um link. Abra o link recebido nesta mesma aba. Se ele abrir em outra aba, retorne à aba original antes de usá-lo.");
  }catch(e){sessionStorage.removeItem(STORAGE);msg("Não foi possível enviar a confirmação. Verifique o e-mail e tente novamente mais tarde.",true);}
  finally{$("send").disabled=false;}
});
async function decide(action){
  if(!accessToken||!currentDetails||!validId(authorizationId))return;
  $("allow").disabled=$("deny").disabled=true;
  try{
    const data=await api("/oauth/authorizations/"+encodeURIComponent(authorizationId)+"/consent",{method:"POST",token:accessToken,body:{action}});
    if(!data.redirect_url)throw new Error("Não houve confirmação da autorização.");
    redirectBack(data.redirect_url);
  }catch(e){msg("Não foi possível concluir. Volte ao ChatGPT e reinicie a conexão.",true);$("allow").disabled=$("deny").disabled=false;}
}
$("allow").addEventListener("click",()=>decide("approve"));
$("deny").addEventListener("click",()=>decide("deny"));
async function init(){
  const code=params.get("code");
  const hasError=params.has("error")||params.has("error_code")||location.hash.includes("error=");
  // Remove query strings/fragments containing temporary OAuth codes before any subsequent actions.
  if(code||hasError)history.replaceState(null,"",CALLBACK);
  if(hasError){msg("O link de acesso não foi aceito. Reinicie a conexão pelo ChatGPT.",true);return;}
  if(code){
    let pending;
    try{pending=JSON.parse(sessionStorage.getItem(STORAGE)||"null");}catch{}
    if(!pending||!validId(pending.authorizationId)||typeof pending.verifier!=="string"||pending.expires<Date.now()){
      msg("Abra o link recebido na aba em que você solicitou o acesso. Para sua segurança, a confirmação não será processada nesta aba.",true);return;
    }
    sessionStorage.removeItem(STORAGE);authorizationId=pending.authorizationId;
    const session=await api("/token?grant_type=pkce",{method:"POST",body:{auth_code:code,code_verifier:pending.verifier}});
    if(typeof session.access_token!=="string")throw new Error("Sessão não confirmada.");
    accessToken=session.access_token;
    // Keep credentials only in memory while the user reviews the consent screen.
    await loadConsent();return;
  }
  if(!validId(authorizationId)){msg("Inicie a conexão pelo ChatGPT para receber uma solicitação de autorização válida.");return;}
  $("login").hidden=false;msg("Entre com o e-mail previamente autorizado para confirmar a identidade.");
}
init().catch(()=>{accessToken=null;currentDetails=null;msg("Não foi possível confirmar o acesso. Reinicie a conexão pelo ChatGPT.",true);});
