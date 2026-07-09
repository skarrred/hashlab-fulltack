/*
 * app.js — wires the DOM to core.js / md5.js / knowledge.js.
 *
 * Two views:
 *   - #authView       sign in / create account, backed by users stored in
 *                      localStorage (username + per-account salt + digest,
 *                      never the raw password).
 *   - #workspaceView  the original HashLab "backend": algorithm picker,
 *                      live digest, strength meter, salt, working panel,
 *                      Hash Bot. Reachable either by logging in, or by
 *                      flipping "Show working view" to peek at it directly.
 */

const USERS_KEY = "hashlab_users_v1";

// ----------------------------------------------------------------------
// storage helpers
// ----------------------------------------------------------------------

function loadUsers() {
  try {
    return JSON.parse(localStorage.getItem(USERS_KEY)) || [];
  } catch {
    return [];
  }
}
function saveUsers(list) {
  localStorage.setItem(USERS_KEY, JSON.stringify(list));
}
function findUser(username) {
  return loadUsers().find(u => u.username.toLowerCase() === username.toLowerCase());
}

// ----------------------------------------------------------------------
// shared state
// ----------------------------------------------------------------------

let authMode = "signin";        // 'signin' | 'signup'
let authAlgorithm = HashLabCore.defaultAlgorithm();
let authSalt = HashLabCore.randomSaltHex(8);
let sessionUser = null;

let wsAlgorithm = HashLabCore.defaultAlgorithm();
let wsSalt = "";
let wsGen = 0; // generation guard against out-of-order async hash results

// ----------------------------------------------------------------------
// element refs
// ----------------------------------------------------------------------

const el = (id) => document.getElementById(id);

const authView = el("authView");
const workspaceView = el("workspaceView");

const tabSignin = el("tabSignin");
const tabSignup = el("tabSignup");
const authTitle = el("authTitle");
const authSubtitle = el("authSubtitle");
const submitBtn = el("submitBtn");
const authForm = el("authForm");
const authError = el("authError");

const usernameInput = el("usernameInput");
const passwordInput = el("passwordInput");
const confirmInput = el("confirmInput");

const metaAlgo = el("metaAlgo");
const metaSalt = el("metaSalt");
const matchDot = el("matchDot");
const statusText = el("statusText");

const workingToggle = el("workingToggle");

const userChips = el("userChips");
const userCount = el("userCount");

const backBtn = el("backBtn");
const sessionBadge = el("sessionBadge");
const sessionUserEl = el("sessionUser");

const algoList = el("algoList");
const algoNameLabel = el("algoNameLabel");
const wsPassword = el("wsPassword");
const wsConfirm = el("wsConfirm");
const wsMatchDot = el("wsMatchDot");
const wsMatchText = el("wsMatchText");
const saltBtn = el("saltBtn");
const saltLabel = el("saltLabel");
const digestOut = el("digestOut");
const digestMeta = el("digestMeta");
const copyBtn = el("copyBtn");
const workingBtn = el("workingBtn");

const orbitCore = el("orbitCore");
const orbitParticles = el("orbitParticles");
const strengthLabel = el("strengthLabel");

const botMessages = el("botMessages");
const botChips = el("botChips");

const workingOverlay = el("workingOverlay");
const workingSteps = el("workingSteps");
const closeWorking = el("closeWorking");

const LEVEL_COLORS = {
  0: "var(--border)", 1: "#ff5c7a", 2: "#ff9a5c", 3: "#ffd95c", 4: "#8fe27d", 5: "#22d3ad",
};

// ----------------------------------------------------------------------
// eye (show/hide password) toggles
// ----------------------------------------------------------------------

function wireEye(btnId, inputEl) {
  const btn = el(btnId);
  btn.textContent = "Show";
  btn.addEventListener("click", () => {
    const isPw = inputEl.type === "password";
    inputEl.type = isPw ? "text" : "password";
    btn.textContent = isPw ? "Hide" : "Show";
    btn.classList.toggle("active", isPw);
  });
}
wireEye("eyeToggle1", passwordInput);
wireEye("eyeToggle2", confirmInput);
wireEye("wsEye1", wsPassword);
wireEye("wsEye2", wsConfirm);

// ----------------------------------------------------------------------
// auth view
// ----------------------------------------------------------------------

function renderAuthMeta() {
  metaAlgo.textContent = `${authAlgorithm.name} · ${authAlgorithm.bits}-bit output`;
  metaSalt.textContent = `Salt: ${authSalt}`;
}

function setAuthMode(mode) {
  authMode = mode;
  tabSignin.classList.toggle("active", mode === "signin");
  tabSignup.classList.toggle("active", mode === "signup");
  authTitle.textContent = "HashLab";
  authSubtitle.textContent = mode === "signin" ? "Sign in to continue" : "Create your account";
  submitBtn.textContent = mode === "signin" ? "Log In" : "Create Account";
  authError.hidden = true;
  refreshAuthStatus();
}
tabSignin.addEventListener("click", () => setAuthMode("signin"));
tabSignup.addEventListener("click", () => setAuthMode("signup"));

function renderUserChips() {
  const users = loadUsers();
  userCount.textContent = String(users.length);
  userChips.innerHTML = "";
  if (users.length === 0) {
    const span = document.createElement("span");
    span.className = "empty-note";
    span.textContent = "No accounts yet — create one above.";
    userChips.appendChild(span);
    return;
  }
  users.forEach(u => {
    const chip = document.createElement("span");
    chip.className = "user-chip";
    chip.textContent = u.username;
    userChips.appendChild(chip);
  });
}

async function refreshAuthStatus() {
  const password = passwordInput.value;
  const confirm = confirmInput.value;

  if (!password && !confirm) {
    setDot(matchDot, "neutral");
    statusText.textContent = "Enter a password and confirm it";
    statusText.style.color = "var(--text-dim)";
    return;
  }
  if (!password) {
    setDot(matchDot, "neutral");
    statusText.textContent = "Enter a password first";
    statusText.style.color = "var(--text-dim)";
    return;
  }
  if (!confirm) {
    setDot(matchDot, "typing");
    statusText.textContent = "Waiting for confirmation…";
    statusText.style.color = "var(--text-dim)";
    return;
  }

  const [pw, cf] = await Promise.all([
    HashLabCore.computeHash(authAlgorithm, password, authSalt),
    HashLabCore.computeHash(authAlgorithm, confirm, authSalt),
  ]);
  if (HashLabCore.hashesMatch(pw.hexDigest, cf.hexDigest)) {
    setDot(matchDot, "match");
    statusText.textContent = authMode === "signin"
      ? "Salted hashes match — you're good to log in"
      : "Salted hashes match — ready to create your account";
    statusText.style.color = "var(--teal)";
  } else {
    setDot(matchDot, "mismatch");
    statusText.textContent = "Hashes don't match";
    statusText.style.color = "var(--danger)";
  }
}

function setDot(dotEl, state) {
  dotEl.className = "match-dot " + state;
}

function showAuthError(msg) {
  authError.textContent = msg;
  authError.hidden = false;
}

[passwordInput, confirmInput].forEach(inp => inp.addEventListener("input", refreshAuthStatus));

authForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  authError.hidden = true;

  const username = usernameInput.value.trim();
  const password = passwordInput.value;
  const confirm = confirmInput.value;

  if (!username) return showAuthError("Enter a username first");
  if (!password || !confirm) return showAuthError("Enter and confirm your password first");

  const [pw, cf] = await Promise.all([
    HashLabCore.computeHash(authAlgorithm, password, authSalt),
    HashLabCore.computeHash(authAlgorithm, confirm, authSalt),
  ]);
  if (!HashLabCore.hashesMatch(pw.hexDigest, cf.hexDigest)) {
    return showAuthError("Hashes don't match — check both fields");
  }

  if (authMode === "signup") {
    if (findUser(username)) {
      return showAuthError(`"${username}" is already taken — try signing in instead`);
    }
    const accountSalt = HashLabCore.randomSaltHex(8);
    const accountHash = await HashLabCore.computeHash(authAlgorithm, password, accountSalt);
    const users = loadUsers();
    users.push({
      username,
      algorithm: authAlgorithm.name,
      salt: accountSalt,
      hash: accountHash.hexDigest,
    });
    saveUsers(users);
    renderUserChips();
    sessionUser = username;
    enterWorkspace(password, true);
  } else {
    const user = findUser(username);
    if (!user) {
      return showAuthError(`No account found for "${username}" — try Create Account`);
    }
    const algo = HashLabCore.getAlgorithm(user.algorithm) || authAlgorithm;
    const attempt = await HashLabCore.computeHash(algo, password, user.salt);
    if (!HashLabCore.hashesMatch(attempt.hexDigest, user.hash)) {
      return showAuthError("Incorrect password — check and try again");
    }
    sessionUser = username;
    enterWorkspace(password, true);
  }
});

workingToggle.addEventListener("click", () => {
  const isOn = workingToggle.getAttribute("aria-checked") === "true";
  const next = !isOn;
  workingToggle.setAttribute("aria-checked", String(next));
  if (next) {
    enterWorkspace(passwordInput.value, false);
  }
});

function resetWorkingToggle() {
  workingToggle.setAttribute("aria-checked", "false");
}

// ----------------------------------------------------------------------
// view switching
// ----------------------------------------------------------------------

function enterWorkspace(carryPassword, loggedIn) {
  authView.hidden = true;
  workspaceView.hidden = false;
  document.title = "HashLab — Workspace";

  if (loggedIn && sessionUser) {
    sessionBadge.hidden = false;
    sessionUserEl.textContent = sessionUser;
    backBtn.textContent = "Log out";
  } else {
    sessionBadge.hidden = true;
    backBtn.textContent = "← Back to login";
  }

  if (carryPassword) {
    wsPassword.value = carryPassword;
  }
  refreshStrength(wsPassword.value);
  refreshHashOutputs();
}

backBtn.addEventListener("click", () => {
  sessionUser = null;
  workspaceView.hidden = true;
  authView.hidden = false;
  document.title = "HashLab — Sign in";
  resetWorkingToggle();
  passwordInput.value = "";
  confirmInput.value = "";
  authError.hidden = true;
  refreshAuthStatus();
});

// ----------------------------------------------------------------------
// workspace: algorithm sidebar
// ----------------------------------------------------------------------

function renderAlgoList() {
  algoList.innerHTML = "";
  HashLabCore.ALGORITHMS.forEach(algo => {
    const item = document.createElement("div");
    item.className = "algo-item" + (algo.name === wsAlgorithm.name ? " selected" : "");
    item.innerHTML = `
      <span class="algo-name-txt">${algo.name}</span>
      <span class="algo-status ${algo.status}">${algo.statusLabel}</span>
    `;
    item.addEventListener("click", () => onAlgorithmChange(algo));
    algoList.appendChild(item);
  });
}

function onAlgorithmChange(algo) {
  if (algo.name === wsAlgorithm.name) return;
  const previous = wsAlgorithm;
  wsAlgorithm = algo;
  algoNameLabel.textContent = algo.name;
  renderAlgoList();
  refreshHashOutputs();
  pushBotMessage(HashLabKnowledge.describeSwitch(previous.name, algo.name));
}

// ----------------------------------------------------------------------
// workspace: strength orbit
// ----------------------------------------------------------------------

function refreshStrength(password) {
  const s = HashLabCore.strengthEval(password);
  const color = LEVEL_COLORS[s.level] || LEVEL_COLORS[0];

  orbitCore.setAttribute("r", String(10 + s.level * 1.8));
  orbitCore.style.fill = resolveColor(color);

  orbitParticles.innerHTML = "";
  if (s.level > 0) {
    for (let i = 0; i < s.level; i++) {
      const theta = (i / s.level) * 2 * Math.PI;
      const r = 34;
      const cx = 42 + r * Math.cos(theta);
      const cy = 42 + r * Math.sin(theta);
      const c = document.createElementNS("http://www.w3.org/2000/svg", "circle");
      c.setAttribute("cx", cx.toFixed(2));
      c.setAttribute("cy", cy.toFixed(2));
      c.setAttribute("r", "3.4");
      c.style.fill = resolveColor(color);
      c.setAttribute("class", "orbit-particle");
      orbitParticles.appendChild(c);
    }
    const anim = document.createElementNS("http://www.w3.org/2000/svg", "animateTransform");
    anim.setAttribute("attributeName", "transform");
    anim.setAttribute("type", "rotate");
    anim.setAttribute("from", "0 42 42");
    anim.setAttribute("to", "360 42 42");
    anim.setAttribute("dur", `${Math.max(1.2, 6 - s.level * 0.9)}s`);
    anim.setAttribute("repeatCount", "indefinite");
    orbitParticles.appendChild(anim);
  }

  if (s.level === 0) {
    strengthLabel.textContent = "Start typing…";
    strengthLabel.style.color = "var(--text-dim)";
  } else if (s.isCommon) {
    strengthLabel.textContent = `${s.label} — found in common password lists`;
    strengthLabel.style.color = "var(--danger)";
  } else {
    strengthLabel.textContent = `${s.label}  ·  ~${Math.round(s.entropyBits)} bits of entropy`;
    strengthLabel.style.color = resolveColor(color);
  }

  const checks = {
    length: s.length >= 8, upper: s.hasUpper, lower: s.hasLower,
    digit: s.hasDigit, symbol: s.hasSymbol,
  };
  document.querySelectorAll(".chip").forEach(chip => {
    const key = chip.dataset.chip;
    chip.classList.toggle("ok", !!checks[key]);
  });
}

function resolveColor(v) {
  if (v.startsWith("var(")) {
    return getComputedStyle(document.documentElement).getPropertyValue(v.slice(4, -1)).trim();
  }
  return v;
}

// ----------------------------------------------------------------------
// workspace: live digest + match
// ----------------------------------------------------------------------

async function refreshHashOutputs() {
  const myGen = ++wsGen;
  const password = wsPassword.value;
  const confirm = wsConfirm.value;
  const algo = wsAlgorithm;

  const saltNote = wsSalt ? " · salted" : "";
  digestMeta.textContent = `${algo.name} · ${algo.bits}-bit output${saltNote}`;

  if (password) {
    const h = await HashLabCore.computeHash(algo, password, wsSalt);
    if (myGen !== wsGen) return;
    digestOut.value = h.hexDigest;
  } else {
    digestOut.value = "—";
  }

  if (!password && !confirm) {
    setDot(wsMatchDot, "neutral");
    wsMatchText.textContent = "Type a password and confirm it";
    wsMatchText.style.color = "var(--text-dim)";
  } else if (!password) {
    setDot(wsMatchDot, "neutral");
    wsMatchText.textContent = "Enter a password first";
    wsMatchText.style.color = "var(--text-dim)";
  } else if (!confirm) {
    setDot(wsMatchDot, "typing");
    wsMatchText.textContent = "Waiting for confirmation…";
    wsMatchText.style.color = "var(--text-dim)";
  } else {
    const [pw, cf] = await Promise.all([
      HashLabCore.computeHash(algo, password, wsSalt),
      HashLabCore.computeHash(algo, confirm, wsSalt),
    ]);
    if (myGen !== wsGen) return;
    if (HashLabCore.hashesMatch(pw.hexDigest, cf.hexDigest)) {
      setDot(wsMatchDot, "match");
      wsMatchText.textContent = wsSalt ? "Salted hashes match — passwords are identical" : "Hashes match — passwords are identical";
      wsMatchText.style.color = "var(--teal)";
    } else {
      setDot(wsMatchDot, "mismatch");
      wsMatchText.textContent = "Hashes don't match";
      wsMatchText.style.color = "var(--danger)";
    }
  }
}

wsPassword.addEventListener("input", () => {
  refreshStrength(wsPassword.value);
  refreshHashOutputs();
});
wsConfirm.addEventListener("input", refreshHashOutputs);

saltBtn.addEventListener("click", () => {
  if (wsSalt) {
    wsSalt = "";
    saltLabel.textContent = "No salt applied";
    saltLabel.style.color = "var(--text-dim)";
    saltBtn.textContent = "Add salt";
  } else {
    wsSalt = HashLabCore.randomSaltHex(8);
    saltLabel.textContent = `Using salt: ${wsSalt}`;
    saltLabel.style.color = "var(--teal)";
    saltBtn.textContent = "Remove salt";
  }
  refreshHashOutputs();
});

copyBtn.addEventListener("click", async () => {
  const text = digestOut.value;
  if (!text || text === "—") return;
  try {
    await navigator.clipboard.writeText(text);
  } catch {
    digestOut.select();
    document.execCommand("copy");
  }
  copyBtn.textContent = "Copied!";
  copyBtn.classList.add("copied");
  setTimeout(() => {
    copyBtn.textContent = "Copy";
    copyBtn.classList.remove("copied");
  }, 900);
});

// ----------------------------------------------------------------------
// working panel (modal)
// ----------------------------------------------------------------------

workingBtn.addEventListener("click", async () => {
  const report = await HashLabCore.buildWorkingReport(wsAlgorithm, wsPassword.value, wsConfirm.value, wsSalt);
  workingSteps.innerHTML = "";
  report.steps.forEach(step => {
    const div = document.createElement("div");
    div.className = "working-step";
    const title = document.createElement("div");
    title.className = "step-title";
    title.textContent = step.title;
    div.appendChild(title);
    step.lines.forEach(line => {
      const p = document.createElement("div");
      p.className = "step-line";
      p.textContent = line;
      div.appendChild(p);
    });
    step.mono.forEach(m => {
      const p = document.createElement("div");
      p.className = "step-mono";
      p.textContent = m;
      div.appendChild(p);
    });
    workingSteps.appendChild(div);
  });
  workingOverlay.hidden = false;
});
closeWorking.addEventListener("click", () => { workingOverlay.hidden = true; });
workingOverlay.addEventListener("click", (e) => {
  if (e.target === workingOverlay) workingOverlay.hidden = true;
});

// ----------------------------------------------------------------------
// Hash Bot
// ----------------------------------------------------------------------

function pushBotMessage(text) {
  const bubble = document.createElement("div");
  bubble.className = "bot-bubble";
  bubble.textContent = text;
  botMessages.appendChild(bubble);
  botMessages.scrollTop = botMessages.scrollHeight;
}

function initBot() {
  botMessages.innerHTML = "";
  pushBotMessage("Hi — I'm Hash Bot. Pick an algorithm on the left or tap a question below and I'll explain what's going on. " + HashLabKnowledge.describe(wsAlgorithm.name));
  botChips.innerHTML = "";
  HashLabKnowledge.QUESTIONS.forEach(q => {
    const chip = document.createElement("button");
    chip.className = "bot-chip";
    chip.type = "button";
    chip.textContent = q.chip;
    chip.addEventListener("click", () => pushBotMessage(q.answer));
    botChips.appendChild(chip);
  });
}

// ----------------------------------------------------------------------
// init
// ----------------------------------------------------------------------

renderAuthMeta();
renderUserChips();
setAuthMode("signin");
renderAlgoList();
algoNameLabel.textContent = wsAlgorithm.name;
initBot();
