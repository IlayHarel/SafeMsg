function byId(id){ return document.getElementById(id); }

const serverUrlInput = byId("serverUrl");
const pingBtn = byId("pingBtn");
const pingResult = byId("pingResult");

const msgInput = byId("msg");
const checkBtn = byId("checkBtn");
const clearBtn = byId("clearBtn");
const statusLine = byId("statusLine");

const scoreBadge = byId("scoreBadge");
const statusBadge = byId("statusBadge");
const riskBar = byId("riskBar");
const explanation = byId("explanation");
const detailsList = byId("detailsList");

function apiBase(){ const v = serverUrlInput.value.trim().replace(/\/$/, ""); return v || "https://127.0.0.1:5000"; }

function applyColor(color){
  // Use the color from the server response ("green"|"orange"|"red") - no client-side score to color logic.
  if (color === "green") {
    scoreBadge.style.background = "rgba(84, 214, 140, 0.20)";
    riskBar.style.background = "rgba(28, 171, 90, 0.75)";
  } else if (color === "orange") {
    scoreBadge.style.background = "rgba(255, 170, 74, 0.18)";
    riskBar.style.background = "rgba(255, 170, 74, 0.75)";
  } else {
    scoreBadge.style.background = "rgba(255, 96, 96, 0.16)";
    riskBar.style.background = "rgba(255, 96, 96, 0.75)";
  }
}

function setLoading(isLoading){
  checkBtn.disabled = isLoading;
  pingBtn.disabled = isLoading;
  checkBtn.textContent = isLoading ? "Checking..." : "Check Message";
}

function renderResult(result){
  const score = Number(result.score ?? 0);
  const status = result.status ?? "ERROR";

  scoreBadge.textContent = isFinite(score) ? String(score) : "-";
  statusBadge.textContent = status;

  riskBar.style.width = `${Math.max(0, Math.min(100, score))}%`;
  applyColor(result.color ?? (status === "ERROR" ? "red" : "green"));

  explanation.textContent = result.explanation ?? "-";

  detailsList.innerHTML = "";
  const details = Array.isArray(result.details) ? result.details : [];
  if(details.length === 0){
    const li = document.createElement("li");
    li.textContent = "No additional details.";
    detailsList.appendChild(li);
  } else {
    for(const d of details){
      const li = document.createElement("li");
      li.textContent = d;
      detailsList.appendChild(li);
    }
  }
}

async function safeJson(res){
  const text = await res.text();
  const ct = (res.headers.get("Content-Type") || "").toLowerCase();
  const looksLikeHtml = ct.includes("text/html") || /^\s*</.test(text);
  if (looksLikeHtml) {
    throw new Error("Server returned HTML instead of JSON. Make sure the URL is the API server: https://127.0.0.1:5000");
  }
  try {
    return JSON.parse(text);
  } catch (_) {
    throw new Error("Invalid response from server (not JSON). Make sure the URL is correct.");
  }
}

async function ping(){
  pingResult.textContent = "Checking...";
  try{
    const res = await fetch(`${apiBase()}/server-status`);
    const data = await safeJson(res);
    pingResult.textContent = `Status: ${data.status}`;
  }catch(e){
    pingResult.textContent = e.message || "Could not connect to server. Make sure it is running and the URL is correct.";
  }
}

async function checkMessage(){
  const text = msgInput.value.trim();
  if(!text){
    statusLine.textContent = "Please enter a message to check.";
    return;
  }
  setLoading(true);
  statusLine.textContent = "";

  const payload = { text, timestamp: new Date().toISOString(), client_id: "web_client" };

  try{
    const res = await fetch(`${apiBase()}/check-msg`, {
      method: "POST",
      headers: { "Content-Type":"application/json" },
      body: JSON.stringify(payload)
    });
    const data = await safeJson(res);
    renderResult(data);
    if (!res.ok) statusLine.textContent = "Server returned an error (see details in result).";
  } catch (e) {
    const msg = e.message || String(e);
    renderResult({ status: "ERROR", score: 0, color: "red", explanation: msg, details: [msg] });
  }finally{
    setLoading(false);
  }
}

function clearAll(){
  msgInput.value = "";
  statusLine.textContent = "";
  renderResult({ status:"OK", score:0, color:"green", explanation:'Enter a message and click "Check Message".', details:[] });
}

pingBtn.addEventListener("click", ping);
checkBtn.addEventListener("click", checkMessage);
clearBtn.addEventListener("click", clearAll);
clearAll();
