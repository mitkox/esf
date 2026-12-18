(function () {
  "use strict";
  var params = new URLSearchParams(window.location.search);
  var ticket = params.get("ticket") || "";
  var display = document.getElementById("display");
  var exportView = document.getElementById("export");
  var status = document.getElementById("status");
  var endButton = document.getElementById("end");
  var keysForm = document.getElementById("keys");
  var textInput = document.getElementById("text");
  var binding = null;
  var stream = null;

  function setStatus(message) { status.textContent = message; }

  function query(path) {
    return path + "?ticket=" + encodeURIComponent(ticket);
  }

  function showFrame(frame) {
    if (frame.type === "display.export") {
      exportView.hidden = false;
      exportView.textContent = frame.text || "";
      return;
    }
    display.textContent = frame.text || "";
  }

  async function sendInput(payload) {
    if (!binding) { return; }
    payload.session = binding.session;
    try {
      var response = await fetch(query(binding.input_url), {
        method: "POST",
        credentials: "same-origin",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload)
      });
      if (!response.ok) { setStatus("Input refused (" + response.status + ")"); }
    } catch (err) {
      setStatus("Input unavailable");
    }
  }

  async function loadBinding() {
    var response = await fetch(query("/gateway/trial/session"), { credentials: "same-origin" });
    if (!response.ok) {
      setStatus("Trial viewer refused (" + response.status + ")");
      return false;
    }
    binding = await response.json();
    document.getElementById("order").textContent = binding.order;
    document.getElementById("assignment").textContent = binding.assignment;
    document.getElementById("session").textContent = binding.session;
    document.getElementById("candidate").textContent = binding.candidate_digest;
    document.title = "ESF review trial " + binding.session;
    return true;
  }

  function openStream() {
    stream = new EventSource(query(binding.stream_url));
    stream.addEventListener("frame", function (event) {
      try { showFrame(JSON.parse(event.data)); } catch (err) { setStatus("Malformed display frame"); }
    });
    stream.addEventListener("close", function () {
      setStatus("Trial session closed");
      if (stream) { stream.close(); stream = null; }
    });
    stream.onerror = function () { setStatus("Trial stream interrupted"); };
  }

  keysForm.addEventListener("submit", function (event) {
    event.preventDefault();
    var text = textInput.value;
    textInput.value = "";
    if (!text) { return; }
    sendInput({ type: "input.key", text: text });
  });

  display.addEventListener("click", function (event) {
    if (!binding) { return; }
    var rect = display.getBoundingClientRect();
    var x = Math.max(0, Math.floor(event.clientX - rect.left));
    var y = Math.max(0, Math.floor(event.clientY - rect.top));
    sendInput({ type: "input.pointer", x: x, y: y });
  });

  window.addEventListener("keydown", function (event) {
    if (event.target === textInput || event.metaKey || event.ctrlKey || event.altKey) { return; }
    if (event.key && event.key.length === 1) {
      event.preventDefault();
      sendInput({ type: "input.key", text: event.key });
    }
  });

  endButton.addEventListener("click", async function () {
    if (!binding) { return; }
    try {
      await fetch(query(binding.end_url), { method: "POST", credentials: "same-origin" });
    } catch (err) {
      setStatus("End request failed");
    }
    setStatus("Trial session ended");
    if (stream) { stream.close(); stream = null; }
  });

  loadBinding().then(function (ok) { if (ok) { openStream(); } });
})();
