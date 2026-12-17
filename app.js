const tabs = document.querySelectorAll(".tab");
const input = document.getElementById("content");
const label = document.getElementById("input-label");
const hint = document.getElementById("hint");
const counter = document.getElementById("counter");
const scanBtn = document.getElementById("scan-btn");
const result = document.getElementById("result");
let currentType = "url";

const config = {
  url: ["Paste a suspicious website link", "https://example.com", "We check the URL's visible structure for common warning signs."],
  message: ["Paste the suspicious SMS or WhatsApp message", "Example: Your account is blocked. Verify now...", "Never include real OTPs, passwords or private details."],
  email: ["Paste the suspicious email text", "Subject: Urgent account verification required...", "You can paste the email text, but do not include private information."]
};

tabs.forEach(tab => tab.addEventListener("click", () => {
  tabs.forEach(item => item.classList.remove("active"));
  tab.classList.add("active");
  currentType = tab.dataset.type;
  label.textContent = config[currentType][0];
  input.placeholder = config[currentType][1];
  hint.textContent = config[currentType][2];
  result.classList.add("hidden");
}));

input.addEventListener("input", () => counter.textContent = `${input.value.length} / 10000`);

scanBtn.addEventListener("click", async () => {
  const content = input.value.trim();
  if (!content) { input.focus(); hint.textContent = "Please enter something to scan."; return; }
  scanBtn.disabled = true;
  scanBtn.querySelector("span").textContent = "Analyzing...";
  try {
    const response = await fetch("/api/scan", {
      method: "POST",
      headers: {"Content-Type": "application/json"},
      body: JSON.stringify({type: currentType, content})
    });
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || "Scan failed.");
    showResult(data);
  } catch (error) {
    result.classList.remove("hidden");
    result.innerHTML = `<h2>Unable to scan</h2><p>${escapeHtml(error.message)}</p>`;
  } finally {
    scanBtn.disabled = false;
    scanBtn.querySelector("span").textContent = "Scan now";
  }
});

function escapeHtml(value) {
  return String(value).replace(/[&<>"']/g, ch => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#039;"}[ch]));
}

function showResult(data) {
  const cls = data.score >= 60 ? "high" : data.score >= 30 ? "mid" : "";
  const findings = data.findings.map(item => `<div class="finding">• ${escapeHtml(item.reason)}</div>`).join("");
  result.innerHTML = `
    <div class="result-top">
      <div><div class="eyebrow">SCAN COMPLETE · ${escapeHtml(data.type.toUpperCase())}</div><h2>Risk assessment</h2><span class="level ${cls}">${escapeHtml(data.level)}</span></div>
      <div class="score">${data.score}<small style="font-size:12px;color:#91a3bb">/100</small></div>
    </div>
    <div class="meter"><span class="${cls}" style="width:${data.score}%"></span></div>
    <h3>What we noticed</h3>${findings}
    <h3>Recommended action</h3><div class="advice">${escapeHtml(data.advice)}</div>
    <p class="disclaimer">${escapeHtml(data.disclaimer)}</p>`;
  result.classList.remove("hidden");
  result.scrollIntoView({behavior:"smooth", block:"nearest"});
}
