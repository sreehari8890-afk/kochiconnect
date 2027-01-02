(function () {
  const form = document.getElementById("publicContactForm");
  if (!form) return;

  const btn = document.getElementById("contactSubmitBtn");
  const statusEl = document.getElementById("contactStatusMsg");

  function setStatus(text, isOk) {
    if (!statusEl) return;
    statusEl.textContent = text;
    statusEl.className = "status-msg " + (isOk ? "status-ok" : "status-err");
  }

  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    setStatus("", false);

    const payload = {
      category: document.getElementById("contactCategory")?.value || "",
      senderName: (document.getElementById("contactName")?.value || "").trim(),
      replyContact: (document.getElementById("contactReply")?.value || "").trim(),
      orderOrCallRef: (document.getElementById("contactRef")?.value || "").trim(),
      message: (document.getElementById("contactMessage")?.value || "").trim(),
      website: (document.getElementById("contactWebsite")?.value || "").trim(),
    };

    if (payload.senderName.length < 2) {
      setStatus("Please enter your name or display name (at least 2 characters).", false);
      return;
    }
    if (payload.replyContact.length < 5) {
      setStatus("Please enter a valid email address or 10-digit mobile number.", false);
      return;
    }
    if (payload.message.length < 10) {
      setStatus("Please describe your enquiry in at least 10 characters.", false);
      return;
    }

    if (btn) btn.disabled = true;
    try {
      const res = await fetch("/api/public/contact", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      const data = await res.json().catch(() => ({}));
      if (res.ok && data.ok && data.status === "notification_accepted") {
        form.reset();
        setStatus(
          data.message || "Your request has been accepted for processing by Kochi Connect Support.",
          true
        );
      } else {
        setStatus(
          data.error || "Your request could not be accepted right now. Please try again later.",
          false
        );
      }
    } catch {
      setStatus("Network error. Your request could not be accepted. Please try again.", false);
    } finally {
      if (btn) btn.disabled = false;
    }
  });
})();
