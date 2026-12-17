const tabs = [...document.querySelectorAll(".tab")];
const input = document.querySelector("#analysis-input");
const inputLabel = document.querySelector("#input-label");
const inputHint = document.querySelector("#input-hint");
const errorBox = document.querySelector("#form-error");
const analyzeButton = document.querySelector("#analyze-button");
let kind = "url";

const modes = {
  url: {
    label: "Suspicious URL",
    placeholder: "Paste a URL to inspect…",
    hint: "Only the text structure is checked. CipherX never opens or fetches the URL.",
  },
  email: {
    label: "Email text",
    placeholder: "Paste the message text here…",
    hint: "Paste plain text only. Links are inspected as text and are never opened.",
  },
  vulnerability: {
    label: "Vulnerability report (JSON)",
    placeholder: '[\n  {"id":"CVE-0000-0000","package":"example-lib","severity":"high","cvss":7.5,"fixed_version":"2.1.0"}\n]',
    hint: "Paste findings from a trusted scanner as a JSON array or an object with a findings array.",
  },
};

tabs.forEach((tab) => tab.addEventListener("click", () => {
  kind = tab.dataset.kind;
  tabs.forEach((item) => {
    const active = item === tab;
    item.classList.toggle("active", active);
    item.setAttribute("aria-selected", String(active));
  });
  inputLabel.textContent = modes[kind].label;
  input.placeholder = modes[kind].placeholder;
  inputHint.textContent = modes[kind].hint;
  errorBox.hidden = true;
}));

document.querySelector("#clear-button").addEventListener("click", () => {
  input.value = "";
  errorBox.hidden = true;
  document.querySelector("#result").hidden = true;
  document.querySelector("#empty-state").hidden = false;
  input.focus();
});

analyzeButton.addEventListener("click", async () => {
  errorBox.hidden = true;
  analyzeButton.disabled = true;
  analyzeButton.querySelector("span").textContent = "Analyzing…";
  try {
    const response = await fetch("/api/analyze", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ type: kind, input: input.value }),
    });
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || "Analysis failed.");
    showResult(data);
  } catch (error) {
    errorBox.textContent = error.message || "Could not reach the local analysis service.";
    errorBox.hidden = false;
  } finally {
    analyzeButton.disabled = false;
    analyzeButton.querySelector("span").textContent = "Run analysis";
  }
});

function showResult(data) {
  document.querySelector("#empty-state").hidden = true;
  document.querySelector("#result").hidden = false;
  document.querySelector("#score").textContent = data.score;
  document.querySelector("#severity").textContent = data.severity.toUpperCase();
  document.querySelector("#severity").className = `severity ${data.severity.toLowerCase()}`;
  document.querySelector("#score-fill").style.width = `${data.score}%`;
  document.querySelector("#score-fill").className = data.severity.toLowerCase();
  document.querySelector("#verdict").textContent = data.verdict;
  document.querySelector("#summary").textContent = data.summary;
  document.querySelector("#disclaimer").textContent = data.disclaimer;
  document.querySelector("#indicator-count").textContent = String(data.indicators.length).padStart(2, "0");
  const list = document.querySelector("#indicators");
  list.replaceChildren();
  if (!data.indicators.length) {
    const item = document.createElement("li");
    item.className = "indicator";
    const title = document.createElement("strong");
    title.textContent = "No configured signals";
    const detail = document.createElement("p");
    detail.textContent = "The absence of indicators does not guarantee the artifact is safe.";
    item.append(title, detail);
    list.append(item);
    return;
  }
  data.indicators.forEach((signal) => {
    const item = document.createElement("li");
    item.className = "indicator";
    const title = document.createElement("strong");
    title.textContent = signal.title;
    const points = document.createElement("small");
    points.textContent = `+${signal.points}`;
    const detail = document.createElement("p");
    detail.textContent = signal.detail;
    item.append(title, points, detail);
    list.append(item);
  });
}
